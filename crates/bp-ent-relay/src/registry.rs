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
    active_client: Arc<Mutex<Option<ActiveClient>>>,
    shutdown_tx: watch::Sender<bool>,
    /// The control plane's own requests and sockets on this VM's hub (phones).
    hub: crate::hub_client::HubMux,
}

#[derive(Clone, Default)]
pub struct TunnelRegistry {
    tunnels: Arc<RwLock<HashMap<VmKey, ActiveTunnel>>>,
    wake_waiters: Arc<RwLock<HashMap<VmKey, Arc<Notify>>>>,
}

impl TunnelRegistry {
    pub fn new() -> Self {
        Self::default()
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
            active_client: Arc::new(Mutex::new(None)),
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
            *tunnel.active_client.lock().await = None;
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

    pub async fn has_active_client(&self, tenant_id: TenantId, vm_id: Uuid) -> bool {
        let Some(tunnel) = self
            .tunnels
            .read()
            .await
            .get(&VmKey::new(tenant_id, vm_id))
            .cloned()
        else {
            return false;
        };
        let active = tunnel
            .active_client
            .lock()
            .await
            .as_ref()
            .is_some_and(|c| !c.tx.is_closed());
        active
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

    /// Attach a desktop/web client to the active VM tunnel.
    /// Rejects a second concurrent client with `409 Conflict` so an existing
    /// user's reply stream can never be silently hijacked.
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
    /// when its peer is gone, replaced by a newcomer without waiting out the idle timeout.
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

        let mut guard = tunnel.active_client.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.tx.is_closed() {
                return Err(Error::conflict(
                    "this VM already has an active desktop session",
                ));
            }
        }

        let (to_client_tx, to_client_rx) = mpsc::channel(256);
        let (probe_tx, probe_rx) = mpsc::channel(1);
        let kick = Arc::new(Notify::new());
        let last_rx = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        *guard = Some(ActiveClient {
            client_session_id,
            tx: to_client_tx,
            probe_tx,
            kick: kick.clone(),
            last_rx: last_rx.clone(),
            probing: Arc::new(Mutex::new(())),
        });
        Ok((
            tunnel.to_vm_tx,
            to_client_rx,
            tunnel.shutdown_tx.subscribe(),
            ClientControl { probe_rx, kick, last_rx },
        ))
    }

    /// Ask the attached desktop session, if any, to prove its peer still answers within `wait`.
    /// `Silent` only when the probe was handed to the session and the whole `wait` passed with no
    /// frame from its peer. Anything else leaves the incumbent in place: checks of one session run
    /// one at a time (a second newcomer waits for the first verdict and then looks again), a
    /// session that cannot take the probe right now is busy, not silent, and a session whose task
    /// ended meanwhile is simply gone (`Free`).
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
        let Some(first_seen) = tunnel.active_client.lock().await.clone() else {
            return ClientProbe::Free;
        };
        let _one_at_a_time = first_seen.probing.lock().await;
        // Whoever checked before us may have replaced it: look at the slot as it is now.
        let Some(client) = tunnel.active_client.lock().await.clone() else {
            return ClientProbe::Free;
        };
        if client.tx.is_closed() {
            return ClientProbe::Free;
        }
        if client.client_session_id != first_seen.client_session_id {
            // Another session holds the slot now (it attached a moment ago): it stays.
            return ClientProbe::Alive;
        }
        if client.last_rx.lock().unwrap().elapsed() < CLIENT_RECENT_RX {
            return ClientProbe::Alive;
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        match client.probe_tx.try_send(ack_tx) {
            Ok(()) => {}
            // Its task has not taken an earlier probe yet: busy. Not evidence of silence.
            Err(mpsc::error::TrySendError::Full(_)) => return ClientProbe::Alive,
            // Its task is gone (or it was attached without control): never evicted on that alone.
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return if client.tx.is_closed() { ClientProbe::Free } else { ClientProbe::Alive };
            }
        }
        match tokio::time::timeout(wait, ack_rx).await {
            Ok(Ok(())) => ClientProbe::Alive,
            // The probe was dropped unanswered: the task ended (the slot frees itself) or took a newer probe.
            Ok(Err(_)) => {
                if client.tx.is_closed() { ClientProbe::Free } else { ClientProbe::Alive }
            }
            // The deadline passed with the probe in the session's hands and nothing heard from its peer.
            Err(_) => ClientProbe::Silent(client.client_session_id),
        }
    }

    /// Close and release the desktop session `client_session_id` (found `Silent`) so a newcomer
    /// can attach. A different session that attached meanwhile is left alone. Returns whether it was released.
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
        let mut guard = tunnel.active_client.lock().await;
        match guard.as_ref() {
            Some(c) if c.client_session_id == client_session_id => {
                c.kick.notify_one();
                *guard = None;
                true
            }
            _ => false,
        }
    }

    /// Release the active client slot when `client_session_id` disconnects.
    pub async fn detach_client(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        client_session_id: Uuid,
    ) {
        let key = VmKey::new(tenant_id, vm_id);
        if let Some(tunnel) = self.tunnels.read().await.get(&key).cloned() {
            let mut guard = tunnel.active_client.lock().await;
            if guard
                .as_ref()
                .is_some_and(|c| c.client_session_id == client_session_id)
            {
                *guard = None;
            }
        }
    }

    /// The control plane's view-client side of a connected VM tunnel: where to
    /// send frames for the VM, and the mux its replies come back through.
    pub async fn hub_client(&self, tenant_id: TenantId, vm_id: Uuid) -> Option<(mpsc::Sender<TunnelPacket>, crate::hub_client::HubMux)> {
        let t = self.tunnels.read().await.get(&VmKey::new(tenant_id, vm_id)).cloned()?;
        Some((t.to_vm_tx, t.hub))
    }

    /// A hub-client frame payload from the VM: to the control plane's own mux, never to the desktop session.
    pub async fn hub_client_from_vm(&self, tenant_id: TenantId, vm_id: Uuid, payload: &[u8]) {
        let tunnel = self.tunnels.read().await.get(&VmKey::new(tenant_id, vm_id)).cloned();
        if let Some(t) = tunnel {
            *t.last_heartbeat.lock().await = OffsetDateTime::now_utc();
            t.hub.deliver(payload).await;
        }
    }

    /// Forward a frame received from a Boat VM to its currently attached desktop client.
    pub async fn forward_from_vm(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        packet: TunnelPacket,
    ) -> Result<()> {
        let key = VmKey::new(tenant_id, vm_id);
        let tunnel = self
            .tunnels
            .read()
            .await
            .get(&key)
            .cloned()
            .ok_or(Error::NotFound)?;
        *tunnel.last_heartbeat.lock().await = OffsetDateTime::now_utc();
        let maybe_tx = tunnel
            .active_client
            .lock()
            .await
            .as_ref()
            .map(|c| c.tx.clone());
        if let Some(tx) = maybe_tx {
            if tokio::time::timeout(std::time::Duration::from_secs(5), tx.send(packet))
                .await
                .is_err()
            {
                tracing::warn!(
                    %tenant_id,
                    %vm_id,
                    "dropping vm->desktop packet: client channel backpressured or closed"
                );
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
    async fn tunnels_are_strictly_isolated_by_tenant_and_reject_concurrent_hijack() {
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

        // First client attaches.
        let c1 = Uuid::new_v4();
        let (to_vm_a, _from_vm_a, _c1_shut) = reg.attach_client(tenant_a, vm_id, c1).await.unwrap();
        let frame = RelayFrame::new(RelayChannel::BackplaneChat, b"hello".to_vec()).unwrap();
        let pkt = TunnelPacket::Json(frame);
        to_vm_a.send(pkt.clone()).await.unwrap();
        assert_eq!(vm_rx_a.recv().await.unwrap(), pkt);

        // Concurrent second client is rejected with 409 Conflict (no silent hijack).
        let c2 = Uuid::new_v4();
        let err = reg.attach_client(tenant_a, vm_id, c2).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);

        // After first client detaches, second client can attach.
        reg.detach_client(tenant_a, vm_id, c1).await;
        assert!(reg.attach_client(tenant_a, vm_id, c2).await.is_ok());

        // force_disconnect_vm signals shutdown watch and drops tunnel.
        assert!(reg.force_disconnect_vm(tenant_a, vm_id).await);
        shut_rx.changed().await.unwrap();
        assert!(*shut_rx.borrow());
        assert!(!reg.is_connected(tenant_a, vm_id).await);
        reg.unregister_vm(tenant_a, vm_id, sess_a).await;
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
        assert_eq!(
            reg.attach_client(tenant, vm_id, Uuid::new_v4()).await.unwrap_err().status(),
            StatusCode::CONFLICT
        );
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
