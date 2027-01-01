//! In-memory registry of active Boat VM outbound mTLS tunnels.
//!
//! Strictly keyed by `(TenantId, vm_id)` so a Boat VM tunnel from tenant A can
//! never be looked up or bridged by a caller in tenant B.

use crate::protocol::RelayFrame;
use bp_ent_core::{Error, Result, TenantId};
use std::collections::HashMap;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, RwLock};
use uuid::Uuid;

/// Opaque validated frame forwarded across the relay without re-parsing JSON or base64.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelPacket {
    Bin(Vec<u8>),
    Json(RelayFrame),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VmKey {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
}

impl VmKey {
    pub fn new(tenant_id: TenantId, vm_id: Uuid) -> Self {
        Self { tenant_id, vm_id }
    }
}

#[derive(Clone)]
struct ActiveClient {
    client_session_id: Uuid,
    tx: mpsc::Sender<TunnelPacket>,
    /// Asks the session's socket task to prove its peer still answers (see [`ClientControl`]).
    probe_tx: mpsc::Sender<oneshot::Sender<()>>,
    /// Tells the session's socket task to close (it was found silent and replaced).
    kick: Arc<Notify>,
    /// When a frame last arrived from this session's peer.
    last_rx: Arc<std::sync::Mutex<std::time::Instant>>,
    /// One liveness check of this session at a time: a second newcomer waits for the first one's verdict.
    probing: Arc<Mutex<()>>,
}

/// Maximum number of concurrent desktop/client sessions attached to a single VM tunnel.
pub const MAX_CLIENTS_PER_VM: usize = 32;

/// A session that received a frame from its peer this recently is alive without asking: a
/// session busy with traffic may be slow to take a probe, and must never lose its slot for that.
pub const CLIENT_RECENT_RX: std::time::Duration = std::time::Duration::from_secs(5);

/// What an attached desktop session's socket task listens to besides traffic.
pub struct ClientControl {
    /// A liveness probe: ping the peer and fire the sender on the next frame received from it.
    pub probe_rx: mpsc::Receiver<oneshot::Sender<()>>,
    /// Notified when this session was found silent and replaced: close the socket.
    pub kick: Arc<Notify>,
    last_rx: Arc<std::sync::Mutex<std::time::Instant>>,
}

impl ClientControl {
    /// A frame arrived from this session's peer just now.
    pub fn heard(&self) {
        *self.last_rx.lock().unwrap() = std::time::Instant::now();
    }
}

/// The state of a VM's desktop session slot, as a newcomer finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientProbe {
    /// Nobody is attached.
    Free,
    /// The attached session answered the probe in time: it keeps the slot.
    Alive,
    /// The attached session (its id) did not answer: its peer is gone (a half-open socket).
    Silent(Uuid),
}

#[derive(Clone)]
struct ActiveTunnel {
    session_id: Uuid,
    connected_at: OffsetDateTime,
    last_heartbeat: Arc<Mutex<OffsetDateTime>>,
    to_vm_tx: mpsc::Sender<TunnelPacket>,
    /// Multi-client fan-out map keyed by `client_session_id` so multiple desktops/clients
    /// can observe and interact with the same remote VM concurrently.
    active_clients: Arc<Mutex<HashMap<Uuid, ActiveClient>>>,
    shutdown_tx: watch::Sender<bool>,
    /// The control plane's own requests and sockets on this VM's hub (phones).
    hub: crate::hub_client::HubMux,
}

// Serialize readiness writes and tunnel handoffs for one VM only. The socket
// keeps the Arc alive until its disconnect work finishes, even after revocation
// removes it from the routing table.
pub(crate) type VmSession = Mutex<Option<(Uuid, String)>>;

#[derive(Clone, Default)]
pub struct TunnelRegistry {
    tunnels: Arc<RwLock<HashMap<VmKey, ActiveTunnel>>>,
    sessions: Arc<Mutex<HashMap<VmKey, std::sync::Weak<VmSession>>>>,
    wake_waiters: Arc<RwLock<HashMap<VmKey, Arc<Notify>>>>,
}

impl TunnelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn vm_session(&self, tenant_id: TenantId, vm_id: Uuid) -> Arc<VmSession> {
        let key = VmKey::new(tenant_id, vm_id);
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(&key).and_then(std::sync::Weak::upgrade) {
            return session;
        }
        sessions.retain(|_, entry| entry.strong_count() != 0);
        let session = Arc::new(Mutex::new(None));
        sessions.insert(key, Arc::downgrade(&session));
        session
    }

    /// Register a newly authenticated Boat VM outbound mTLS tunnel.
    /// Returns `(session_id, rx_from_clients, shutdown_rx)` and notifies any
    /// waiting desktop session. If a previous tunnel existed for the same VM,
    /// it is signalled to shut down.
    pub async fn register_vm(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> (Uuid, mpsc::Receiver<TunnelPacket>, watch::Receiver<bool>) {
        let key = VmKey::new(tenant_id, vm_id);
        let session_id = Uuid::new_v4();
        let (to_vm_tx, to_vm_rx) = mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let now = OffsetDateTime::now_utc();
        let tunnel = ActiveTunnel {
            session_id,
            connected_at: now,
            last_heartbeat: Arc::new(Mutex::new(now)),
            to_vm_tx,
            active_clients: Arc::new(Mutex::new(HashMap::new())),
            shutdown_tx,
            hub: Default::default(),
        };
        if let Some(prev) = self.tunnels.write().await.insert(key, tunnel) {
            let _ = prev.shutdown_tx.send(true);
            prev.hub.close_all();
        }

        if let Some(notify) = self.wake_waiters.read().await.get(&key).cloned() {
            notify.notify_waiters();
        }
        (session_id, to_vm_rx, shutdown_rx)
    }

    /// Immediately terminate and remove any live tunnel for `(tenant_id, vm_id)`
    /// (called on cert revocation, VM stop, or VM termination).
    pub async fn force_disconnect_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> bool {
        let key = VmKey::new(tenant_id, vm_id);
        if let Some(tunnel) = self.tunnels.write().await.remove(&key) {
            let _ = tunnel.shutdown_tx.send(true);
            tunnel.hub.close_all();
            let mut clients = tunnel.active_clients.lock().await;
            for c in clients.values() {
                c.kick.notify_one();
            }
            clients.clear();
            true
        } else {
            false
        }
    }

    /// Unregister only if the disconnecting session matches `session_id`.
    pub async fn unregister_vm(&self, tenant_id: TenantId, vm_id: Uuid, session_id: Uuid) {
        let key = VmKey::new(tenant_id, vm_id);
        let mut map = self.tunnels.write().await;
        if let Some(existing) = map.get(&key) {
            if existing.session_id == session_id {
                let _ = existing.shutdown_tx.send(true);
                existing.hub.close_all();
                map.remove(&key);
            }
        }
    }

    pub async fn is_connected(&self, tenant_id: TenantId, vm_id: Uuid) -> bool {
        self.tunnels
            .read()
            .await
            .contains_key(&VmKey::new(tenant_id, vm_id))
    }

    pub async fn active_client_count(&self, tenant_id: TenantId, vm_id: Uuid) -> usize {
        let Some(tunnel) = self
            .tunnels
            .read()
            .await
            .get(&VmKey::new(tenant_id, vm_id))
            .cloned()
        else {
            return 0;
        };
        let mut clients = tunnel.active_clients.lock().await;
        clients.retain(|_, c| !c.tx.is_closed());
        clients.len()
    }

    pub async fn has_active_client(&self, tenant_id: TenantId, vm_id: Uuid) -> bool {
        self.active_client_count(tenant_id, vm_id).await > 0
    }

    pub async fn is_at_client_cap(&self, tenant_id: TenantId, vm_id: Uuid) -> bool {
        self.active_client_count(tenant_id, vm_id).await >= MAX_CLIENTS_PER_VM
    }

    pub async fn touch_heartbeat(&self, tenant_id: TenantId, vm_id: Uuid) {
        if let Some(t) = self.tunnels.read().await.get(&VmKey::new(tenant_id, vm_id)) {
            *t.last_heartbeat.lock().await = OffsetDateTime::now_utc();
        }
    }

    /// Return a `Notify` signalled when `(tenant_id, vm_id)` dials in.
    pub async fn wake_notifier(&self, tenant_id: TenantId, vm_id: Uuid) -> Arc<Notify> {
        let key = VmKey::new(tenant_id, vm_id);
        let mut map = self.wake_waiters.write().await;
        map.entry(key).or_insert_with(|| Arc::new(Notify::new())).clone()
    }

    /// Attach a desktop/web client to the active VM tunnel (multi-client concurrent up to `MAX_CLIENTS_PER_VM`).
    pub async fn attach_client(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        client_session_id: Uuid,
    ) -> Result<(
        mpsc::Sender<TunnelPacket>,
        mpsc::Receiver<TunnelPacket>,
        watch::Receiver<bool>,
    )> {
        let (tx, rx, shut, _control) = self
            .attach_client_with_control(tenant_id, vm_id, client_session_id)
            .await?;
        Ok((tx, rx, shut))
    }

    /// [`Self::attach_client`], plus the session's [`ClientControl`] so it can be probed and,
    /// when its peer is gone, evicted without waiting out the idle timeout.
    pub async fn attach_client_with_control(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        client_session_id: Uuid,
    ) -> Result<(
        mpsc::Sender<TunnelPacket>,
        mpsc::Receiver<TunnelPacket>,
        watch::Receiver<bool>,
        ClientControl,
    )> {
        let key = VmKey::new(tenant_id, vm_id);
        let tunnel = self
            .tunnels
            .read()
            .await
            .get(&key)
            .cloned()
            .ok_or(Error::NotFound)?;

        let mut guard = tunnel.active_clients.lock().await;
        guard.retain(|_, c| !c.tx.is_closed());
        if guard.len() >= MAX_CLIENTS_PER_VM && !guard.contains_key(&client_session_id) {
            return Err(Error::conflict(
                "this VM has reached the maximum number of concurrent desktop sessions",
            ));
        }

        let (to_client_tx, to_client_rx) = mpsc::channel(256);
        let (probe_tx, probe_rx) = mpsc::channel(1);
        let kick = Arc::new(Notify::new());
        let last_rx = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        guard.insert(
            client_session_id,
            ActiveClient {
                client_session_id,
                tx: to_client_tx,
                probe_tx,
                kick: kick.clone(),
                last_rx: last_rx.clone(),
                probing: Arc::new(Mutex::new(())),
            },
        );
        Ok((
            tunnel.to_vm_tx,
            to_client_rx,
            tunnel.shutdown_tx.subscribe(),
            ClientControl { probe_rx, kick, last_rx },
        ))
    }

    /// Ask the quietest attached desktop session, if any, to prove its peer still answers within `wait`.
    /// `Silent` only when the probe was handed to the session and the whole `wait` passed with no
    /// frame from its peer.
    pub async fn probe_active_client(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        wait: std::time::Duration,
    ) -> ClientProbe {
        let Some(tunnel) = self
            .tunnels
            .read()
            .await
            .get(&VmKey::new(tenant_id, vm_id))
            .cloned()
        else {
            return ClientProbe::Free;
        };
        let first_seen = {
            let mut clients = tunnel.active_clients.lock().await;
            clients.retain(|_, c| !c.tx.is_closed());
            clients
                .values()
                .min_by_key(|c| *c.last_rx.lock().unwrap())
                .cloned()
        };
        let Some(first_seen) = first_seen else {
            return ClientProbe::Free;
        };
        let _one_at_a_time = first_seen.probing.lock().await;
        let Some(client) = tunnel
            .active_clients
            .lock()
            .await
            .get(&first_seen.client_session_id)
            .cloned()
        else {
            return ClientProbe::Free;
        };
        if client.tx.is_closed() {
            return ClientProbe::Free;
        }
        if client.last_rx.lock().unwrap().elapsed() < CLIENT_RECENT_RX {
            return ClientProbe::Alive;
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        match client.probe_tx.try_send(ack_tx) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return ClientProbe::Alive,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return if client.tx.is_closed() { ClientProbe::Free } else { ClientProbe::Alive };
            }
        }
        match tokio::time::timeout(wait, ack_rx).await {
            Ok(Ok(())) => ClientProbe::Alive,
            Ok(Err(_)) => {
                if client.tx.is_closed() { ClientProbe::Free } else { ClientProbe::Alive }
            }
            Err(_) => ClientProbe::Silent(client.client_session_id),
        }
    }

    /// Close and release the desktop session `client_session_id` (found `Silent`).
    /// Other concurrent clients are left untouched. Returns whether it was released.
    pub async fn evict_client(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        client_session_id: Uuid,
    ) -> bool {
        let Some(tunnel) = self
            .tunnels
            .read()
            .await
            .get(&VmKey::new(tenant_id, vm_id))
            .cloned()
        else {
            return false;
        };
        let mut guard = tunnel.active_clients.lock().await;
        if let Some(c) = guard.remove(&client_session_id) {
            c.kick.notify_one();
            true
        } else {
            false
        }
    }

    /// Release `client_session_id` when it disconnects (leaving other concurrent clients intact).
    pub async fn detach_client(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        client_session_id: Uuid,
    ) {
        let key = VmKey::new(tenant_id, vm_id);
        if let Some(tunnel) = self.tunnels.read().await.get(&key).cloned() {
            tunnel.active_clients.lock().await.remove(&client_session_id);
        }
    }

    /// The control plane's view-client side of a connected VM tunnel: where to
    /// send frames for the VM, and the mux its replies come back through.
    pub async fn hub_client(&self, tenant_id: TenantId, vm_id: Uuid) -> Option<(mpsc::Sender<TunnelPacket>, crate::hub_client::HubMux)> {
        let t = self.tunnels.read().await.get(&VmKey::new(tenant_id, vm_id)).cloned()?;
        Some((t.to_vm_tx, t.hub))
    }

    /// A hub-client frame payload from the VM: to the control plane's own mux, never to the desktop session.
    pub async fn hub_client_from_vm(&self, tenant_id: TenantId, vm_id: Uuid, session_id: Uuid, payload: &[u8]) {
        let tunnel = self.tunnels.read().await.get(&VmKey::new(tenant_id, vm_id)).cloned();
        if let Some(t) = tunnel.filter(|t| t.session_id == session_id) {
            *t.last_heartbeat.lock().await = OffsetDateTime::now_utc();
            t.hub.deliver(payload).await;
        }
    }

    /// Forward a frame received from a remote VM to all currently attached desktop/web clients.
    /// Uses non-blocking `try_send` so one stalled/backpressured observer can NEVER head-of-line
    /// block the VM tunnel or delay other live clients.
    pub async fn forward_from_vm(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        session_id: Uuid,
        packet: TunnelPacket,
    ) -> Result<()> {
        let key = VmKey::new(tenant_id, vm_id);
        let tunnel = self
            .tunnels
            .read()
            .await
            .get(&key)
            .filter(|t| t.session_id == session_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        *tunnel.last_heartbeat.lock().await = OffsetDateTime::now_utc();
        let targets: Vec<(Uuid, mpsc::Sender<TunnelPacket>)> = {
            let mut clients = tunnel.active_clients.lock().await;
            clients.retain(|_, c| !c.tx.is_closed());
            clients
                .iter()
                .map(|(id, c)| (*id, c.tx.clone()))
                .collect()
        };
        let mut evict = Vec::new();
        let last_idx = targets.len().saturating_sub(1);
        let mut pkt_opt = Some(packet);
        for (idx, (cid, tx)) in targets.into_iter().enumerate() {
            let pkt = if idx == last_idx {
                pkt_opt.take().unwrap()
            } else {
                pkt_opt.as_ref().unwrap().clone()
            };
            match tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => evict.push(cid),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!(
                        %tenant_id,
                        %vm_id,
                        client_session_id = %cid,
                        "evicting backpressured client so it reconnects and resyncs without a stream gap"
                    );
                    evict.push(cid);
                }
            }
        }
        if !evict.is_empty() {
            let mut clients = tunnel.active_clients.lock().await;
            for cid in evict {
                if let Some(c) = clients.remove(&cid) {
                    c.kick.notify_one();
                }
            }
        }
        Ok(())
    }

    pub async fn connected_since(&self, tenant_id: TenantId, vm_id: Uuid) -> Option<OffsetDateTime> {
        self.tunnels
            .read()
            .await
            .get(&VmKey::new(tenant_id, vm_id))
            .map(|t| t.connected_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RelayChannel;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn tunnels_are_strictly_isolated_by_tenant_and_fan_out_to_concurrent_clients() {
        let reg = TunnelRegistry::new();
        let tenant_a = TenantId::new();
        let tenant_b = TenantId::new();
        let vm_id = Uuid::new_v4();

        let (sess_a, mut vm_rx_a, mut shut_rx) = reg.register_vm(tenant_a, vm_id).await;
        assert!(reg.is_connected(tenant_a, vm_id).await);
        assert!(!reg.is_connected(tenant_b, vm_id).await);
        assert!(reg
            .attach_client(tenant_b, vm_id, Uuid::new_v4())
            .await
            .is_err());

        // First and second clients attach concurrently to the same VM.
        let c1 = Uuid::new_v4();
        let c2 = Uuid::new_v4();
        let (to_vm_1, mut from_vm_1, _c1_shut) = reg.attach_client(tenant_a, vm_id, c1).await.unwrap();
        let (to_vm_2, mut from_vm_2, _c2_shut) = reg.attach_client(tenant_a, vm_id, c2).await.unwrap();
        assert_eq!(reg.active_client_count(tenant_a, vm_id).await, 2);

        // Both clients can send to the VM.
        let frame1 = RelayFrame::new(RelayChannel::BackplaneChat, b"from-c1".to_vec()).unwrap();
        let frame2 = RelayFrame::new(RelayChannel::BackplaneChat, b"from-c2".to_vec()).unwrap();
        to_vm_1.send(TunnelPacket::Json(frame1.clone())).await.unwrap();
        to_vm_2.send(TunnelPacket::Json(frame2.clone())).await.unwrap();
        assert_eq!(vm_rx_a.recv().await.unwrap(), TunnelPacket::Json(frame1));
        assert_eq!(vm_rx_a.recv().await.unwrap(), TunnelPacket::Json(frame2));

        // Frames from the VM fan out to both concurrent clients.
        let reply = TunnelPacket::Bin(b"vm-broadcast".to_vec());
        reg.forward_from_vm(tenant_a, vm_id, sess_a, reply.clone()).await.unwrap();
        assert_eq!(from_vm_1.recv().await.unwrap(), reply);
        assert_eq!(from_vm_2.recv().await.unwrap(), reply);

        // Detaching c1 leaves c2 attached and receiving frames.
        reg.detach_client(tenant_a, vm_id, c1).await;
        assert_eq!(reg.active_client_count(tenant_a, vm_id).await, 1);
        let reply2 = TunnelPacket::Bin(b"only-c2".to_vec());
        reg.forward_from_vm(tenant_a, vm_id, sess_a, reply2.clone()).await.unwrap();
        assert_eq!(from_vm_2.recv().await.unwrap(), reply2);

        // Enforcing MAX_CLIENTS_PER_VM returns 409 Conflict when full.
        let mut extras = Vec::new();
        for _ in 1..MAX_CLIENTS_PER_VM {
            extras.push(reg.attach_client(tenant_a, vm_id, Uuid::new_v4()).await.unwrap());
        }
        assert!(reg.is_at_client_cap(tenant_a, vm_id).await);
        let err = reg.attach_client(tenant_a, vm_id, Uuid::new_v4()).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);
        drop(extras);

        // force_disconnect_vm signals shutdown watch and drops tunnel.
        assert!(reg.force_disconnect_vm(tenant_a, vm_id).await);
        shut_rx.changed().await.unwrap();
        assert!(*shut_rx.borrow());
        assert!(!reg.is_connected(tenant_a, vm_id).await);
        reg.unregister_vm(tenant_a, vm_id, sess_a).await;
    }

    #[tokio::test]
    async fn retiring_socket_cannot_deliver_to_replacement_clients() {
        let reg = TunnelRegistry::new();
        let tenant = TenantId::new();
        let vm = Uuid::new_v4();
        let (old, _, shutdown) = reg.register_vm(tenant, vm).await;
        let (new, _, _) = reg.register_vm(tenant, vm).await;
        assert!(*shutdown.borrow());
        let (_, mut rx, _) = reg.attach_client(tenant, vm, Uuid::new_v4()).await.unwrap();
        let packet = TunnelPacket::Bin(vec![42]);
        assert!(reg.forward_from_vm(tenant, vm, old, packet.clone()).await.is_err());
        reg.unregister_vm(tenant, vm, old).await;
        assert!(rx.try_recv().is_err());
        reg.forward_from_vm(tenant, vm, new, packet.clone()).await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), packet);
    }

    #[tokio::test]
    async fn stalled_observer_never_blocks_fan_out_to_live_client() {
        let reg = TunnelRegistry::new();
        let tenant = TenantId::new();
        let vm_id = Uuid::new_v4();
        let (sess, _vm_rx, _shut) = reg.register_vm(tenant, vm_id).await;

        // c_slow never reads its receiver; c_live actively consumes frames.
        let c_slow = Uuid::new_v4();
        let c_live = Uuid::new_v4();
        let (_t1, _rx_slow, _s1, ctrl_slow) = reg.attach_client_with_control(tenant, vm_id, c_slow).await.unwrap();
        let (_t2, mut rx_live, _s2) = reg.attach_client(tenant, vm_id, c_live).await.unwrap();

        // Fill c_slow's 256-slot buffer completely, then send more frames.
        let start = std::time::Instant::now();
        for i in 0..260u32 {
            let pkt = TunnelPacket::Bin(i.to_be_bytes().to_vec());
            reg.forward_from_vm(tenant, vm_id, sess, pkt.clone()).await.unwrap();
            assert_eq!(rx_live.recv().await.unwrap(), pkt);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "stalled observer must not head-of-line block live client (took {:?})",
            start.elapsed()
        );
        // Stalled observer must be evicted and kicked so it reconnects cleanly instead of continuing with a gap.
        assert_eq!(reg.active_client_count(tenant, vm_id).await, 1);
        tokio::time::timeout(std::time::Duration::from_secs(1), ctrl_slow.kick.notified())
            .await
            .expect("stalled observer must be kicked on buffer overflow");
    }

    #[tokio::test]
    async fn a_silent_desktop_session_is_replaced_and_a_live_one_keeps_its_slot() {
        let reg = TunnelRegistry::new();
        let (tenant, other_tenant, vm_id) = (TenantId::new(), TenantId::new(), Uuid::new_v4());
        let wait = std::time::Duration::from_millis(200);
        assert_eq!(reg.probe_active_client(tenant, vm_id, wait).await, ClientProbe::Free, "no tunnel");
        let (_sess, _vm_rx, _shut) = reg.register_vm(tenant, vm_id).await;
        assert_eq!(reg.probe_active_client(tenant, vm_id, wait).await, ClientProbe::Free, "nobody attached");

        // A live session: its task answers the probe, so it keeps the slot and a newcomer is refused.
        let c1 = Uuid::new_v4();
        let (_to_vm, _from_vm, _s, mut control) = reg.attach_client_with_control(tenant, vm_id, c1).await.unwrap();
        // Heard from a moment ago (it just attached): alive without a probe, however slow its task is.
        assert_eq!(reg.probe_active_client(tenant, vm_id, wait).await, ClientProbe::Alive);
        assert!(control.probe_rx.try_recv().is_err(), "no probe was sent to a session heard from just now");
        // Quiet for longer than that: it is asked.
        let quiet = |c: &ClientControl| {
            *c.last_rx.lock().unwrap() = std::time::Instant::now() - CLIENT_RECENT_RX - std::time::Duration::from_secs(1)
        };
        quiet(&control);
        let answering = tokio::spawn(async move {
            let ack = control.probe_rx.recv().await.unwrap();
            let _ = ack.send(());
            control
        });
        assert_eq!(reg.probe_active_client(tenant, vm_id, wait).await, ClientProbe::Alive);
        let mut control = answering.await.unwrap();
        // (answering the probe is itself a frame heard; quiet again for the silent case)
        quiet(&control);

        // The same session, now silent (it takes the probe and never answers): found Silent, not Alive.
        let silent = reg.probe_active_client(tenant, vm_id, wait).await;
        assert_eq!(silent, ClientProbe::Silent(c1));
        let unanswered = control.probe_rx.recv().await.unwrap();
        // A probe the session's task has not even taken yet is "busy", never "silent": two newcomers at once
        // (the second waits for the first), and the incumbent is judged by one observed deadline only.
        let (first, second) = tokio::join!(
            reg.probe_active_client(tenant, vm_id, wait),
            reg.probe_active_client(tenant, vm_id, wait)
        );
        assert!(
            matches!((first, second), (ClientProbe::Silent(_), ClientProbe::Alive) | (ClientProbe::Alive, ClientProbe::Silent(_))),
            "one deadline observed, the other check found its probe untaken: {first:?} {second:?}"
        );
        while control.probe_rx.try_recv().is_ok() {}
        // A probe dropped unanswered by a session that is still attached is not silence either.
        drop(unanswered);
        let dropped = {
            let reg2 = reg.clone();
            let check = tokio::spawn(async move { reg2.probe_active_client(tenant, vm_id, std::time::Duration::from_secs(5)).await });
            drop(control.probe_rx.recv().await.unwrap());
            check.await.unwrap()
        };
        assert_eq!(dropped, ClientProbe::Alive);

        // Another tenant can neither probe nor evict it; a wrong session id evicts nothing.
        assert_eq!(reg.probe_active_client(other_tenant, vm_id, wait).await, ClientProbe::Free);
        assert!(!reg.evict_client(other_tenant, vm_id, c1).await);
        assert!(!reg.evict_client(tenant, vm_id, Uuid::new_v4()).await);
        assert!(reg.has_active_client(tenant, vm_id).await);

        // Evicting it tells its task to close and frees the slot for the newcomer.
        assert!(reg.evict_client(tenant, vm_id, c1).await);
        tokio::time::timeout(std::time::Duration::from_secs(1), control.kick.notified())
            .await
            .expect("the replaced session is told to close");
        let c2 = Uuid::new_v4();
        let _newcomer = reg.attach_client(tenant, vm_id, c2).await.expect("the newcomer attaches");
        // The replaced session's late detach must not release the newcomer's slot.
        reg.detach_client(tenant, vm_id, c1).await;
        assert!(reg.has_active_client(tenant, vm_id).await);
    }
}
