//! Backplane Enterprise Zero-Tailscale Boat VM Relay (`bp-ent-relay`).
//!
//! Provides:
//! - Short-lived (`<= 24h`) X.509 device CA with SPIFFE SAN identities (`ca`)
//! - Pure-Rust TLS 1.3 + mandatory mTLS listener with cert auto-rotation (`mtls_server`)
//! - Strict tenant-scoped active tunnel registry (`registry`)
//! - Closed-channel base64 relay framing with zero SSRF (`protocol`)
//! - Boat VM lifecycle, idle auto-stop, wake-on-connect, and Stripe `UsageRecord` metering (`lifecycle`)
//! - Cost guardrails: billing gate, monthly VM-minute cap, reconciler (`guard`)
//! - Axum HTTP/WebSocket routes & SQLx migrations (`routes`)

#![forbid(unsafe_code)]

pub mod bridge;
pub mod ca;
pub mod credit_ledger;
pub mod desktop_link;
pub mod ec2_provisioner;
pub mod guard;
pub mod lifecycle;
pub mod login;
pub mod hub_client;
pub mod hub_snapshots;
pub mod mtls_server;
pub mod protocol;
pub mod registry;
pub mod routes;
pub mod vm_config;
pub mod vm_pairing;
pub mod vm_secrets;

pub use ca::{
    BoatCa, IssuedDeviceCert, SignedDeviceCert, VerifiedBoatIdentity, MAX_DEVICE_CERT_TTL_SECS,
};
pub use credit_ledger::{
    microcredits_to_credit_hundredths, settlement_idempotency_key, AcceptedReadinessReceipt,
    CreditSettlementSink, GenerationBillingSnapshot, InMemoryCreditLedger,
    InMemoryCreditSettlementSink, IntervalKind, MeterInterval, ReadinessAttempt,
    ReadinessReceiptSubmission, SaveDrainOutcome, SettlementOutboxEntry, SettlementStatus,
    SponsorHandoffOutcome, SponsorHandoffRequest, WorkspaceCreditLedger, FREE_IDLE_GRACE_SECS,
    FREE_SAVE_DRAIN_BUDGET_SECS, INCLUDED_S3_STORAGE_GB, MICROCREDITS_PER_CREDIT,
    S3_OVERAGE_CREDITS_PER_GB_MO, STANDARD_WORKSPACE_CREDITS_PER_HOUR,
    STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
};
pub use ec2_provisioner::{
    provisioner_from_env, render_vm_cloud_init, render_vm_cloud_init_named, vm_hostname, Ec2Config, Ec2Transport, Ec2VmProvisioner,
    SigV4Input,
};
pub use guard::{
    enforce_once, ensure_may_start, minutes_used, monthly_cap, reconcile_once, AllowAll, ComputeGate,
    ComputeVerdict, GuardConfig, GuardJob, ReconcileReport,
};
pub use lifecycle::{
    reap_idle_vms, reap_idle_vms_with_busy_ceiling, reap_idle_vms_with_registry, BUSY_CEILING, InMemoryUsageMeterSink, LocalMockProvisioner, VmSeen,
    NoopUsageMeterSink, UsageMeterSink, UsageRecord, VmProvisioner, VmState,
};
pub use mtls_server::MtlsRelayServer;
pub use protocol::{RelayChannel, RelayFrame, MAX_FRAME_BYTES, MAX_WS_MESSAGE_BYTES};
pub use registry::{ClientControl, ClientProbe, TunnelPacket, TunnelRegistry};
pub use routes::{
    client_router_with_state, migrator, mtls_router_with_state, router, router_with_state,
    BoatVmDto, RelayConfig, RelayState,
};
