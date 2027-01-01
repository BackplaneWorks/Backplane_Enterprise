//! Comprehensive unit and Postgres integration tests for the Cloud Workspace
//! credit ledger (`0207_microvm_hosts_and_tiers.sql`,
//! `0208_workspace_credit_ledger.sql`, and `bp_ent_relay::credit_ledger`).
//!
//! Covers every hard invariant:
//! 1. `btree_gist` / half-open `[cursor_start_sec, cursor_end_sec)` overlap rejection
//! 2. Free windows (`idle_grace`, `outage`, `save_drain`) never advance or overlap the paid cursor
//! 3. Server-issued `attempt_nonce` lifecycle: stale/mismatched/disconnect-invalidated/replayed
//!    nonces and `tool_ready_ok = false` are rejected and never start paid metering
//! 4. All 4 mandatory readiness fixtures (stale receipt after reconnect, healthy mTLS with
//!    blocked S3 hydration, tool-open failure, hibernate-resume fallback)
//! 5. Atomic sponsor handoff in one transaction (`[t0, t1)` -> `[t1, NULL)` at exact cursor `t1`)
//! 6. Cap-exhaustion free 60s save-and-drain (`rate_microcredits_per_sec = 0`, `cursor_* IS NULL`)
//! 7. Idempotent `workspace_settlement_outbox` enqueue and Stripe flush replay safety
//! 8. Generation billing snapshot excludes internal `attempt_nonce`

use bp_ent_core::testkit::TestDb;
use bp_ent_core::{Error, TenantId};
use bp_ent_relay::{
    microcredits_to_credit_hundredths, migrator, settlement_idempotency_key,
    InMemoryCreditLedger, InMemoryCreditSettlementSink, IntervalKind, ReadinessReceiptSubmission,
    SettlementStatus, SponsorHandoffRequest, WorkspaceCreditLedger,
    FREE_SAVE_DRAIN_BUDGET_SECS, STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

// ============================================================================
// Pure-Rust deterministic unit tests (always run, no external DB required)
// ============================================================================

#[tokio::test]
async fn unit_paid_interval_overlap_is_rejected_and_adjacent_is_allowed() {
    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let user = Uuid::new_v4();

    // Adjacent [0, 300) and [300, 600) must both succeed.
    let first = ledger
        .insert_closed_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            0,
            300,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert_eq!(first.ready_seconds(), 300);

    let second = ledger
        .insert_closed_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            300,
            600,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert_eq!(second.ready_seconds(), 300);

    // Overlapping [250, 350) must be rejected with Conflict.
    let overlap = ledger
        .insert_closed_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            250,
            350,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(
        matches!(overlap, Err(Error::Conflict(_))),
        "expected Conflict on overlapping paid interval, got {overlap:?}"
    );

    // Same cursor range on a NEW generation (generation=2) must succeed.
    let gen2 = ledger
        .insert_closed_paid_interval(
            tenant,
            vm,
            2,
            tenant,
            Some(user),
            0,
            300,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert_eq!(gen2.generation, 2);
}

#[tokio::test]
async fn unit_free_windows_never_advance_or_overlap_paid_cursor() {
    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let user = Uuid::new_v4();

    let attempt = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();

    let paid = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    let (closed, _) = ledger
        .close_paid_interval(tenant, vm, 1, paid.transition_id, 720)
        .await
        .unwrap();
    assert_eq!(closed.ready_seconds(), 720);

    // Record free idle_grace (600s) and outage (120s) windows using wall clock.
    let t0 = OffsetDateTime::now_utc();
    let idle = ledger
        .record_free_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            IntervalKind::IdleGrace,
            t0,
            Some(t0 + Duration::seconds(600)),
        )
        .await
        .unwrap();
    assert_eq!(idle.rate_microcredits_per_sec, 0);
    assert!(idle.cursor_start_sec.is_none());
    assert!(idle.cursor_end_sec.is_none());
    assert_eq!(idle.wall_duration_sec, Some(600));
    assert_eq!(idle.ready_seconds(), 0);
    assert_eq!(idle.microcredits_charged(), 0);

    let outage = ledger
        .record_free_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            IntervalKind::Outage,
            t0 + Duration::seconds(600),
            Some(t0 + Duration::seconds(720)),
        )
        .await
        .unwrap();
    assert_eq!(outage.rate_microcredits_per_sec, 0);
    assert_eq!(outage.wall_duration_sec, Some(120));

    // Resume paid cursor right at 720s (unaffected by free windows).
    let resumed = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            720,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    ledger
        .close_paid_interval(tenant, vm, 1, resumed.transition_id, 1800)
        .await
        .unwrap();

    let snap = ledger.summarize_generation(tenant, vm, 1).await;
    assert_eq!(snap.ready_seconds_total, 1800);
    assert_eq!(snap.free_idle_grace_sec, 600);
    assert_eq!(snap.free_outage_sec, 120);
    assert_eq!(snap.credits_charged_hundredths, 2000); // 20.00 credits ($0.20)
}

#[tokio::test]
async fn unit_readiness_nonce_replay_disconnect_and_four_mandatory_fixtures() {
    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let user = Uuid::new_v4();

    // Fixture (b): Healthy mTLS connect with NO accepted receipt (blocked S3 hydration) -> 0 credits.
    let no_receipt_err = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(matches!(no_receipt_err, Err(Error::Conflict(_))));

    // Mint attempt nonce #1 for manifest_rev = 41.
    let attempt1 = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();

    // Fixture (c): Tool-open failure (`tool_ready_ok = false`) -> rejected, paid cursor stays paused.
    let tool_fail = ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt1.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: false,
            cert_serial: "0123456789abcdef".into(),
        })
        .await;
    assert!(matches!(tool_fail, Err(Error::Invalid(_))));

    // Fixture (a): Disconnect invalidates attempt1; stale receipt after reconnect MUST fail.
    let invalidated = ledger.invalidate_attempt_nonces(tenant, vm, 1).await;
    assert_eq!(invalidated, 1);
    let stale_after_disconnect = ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt1.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await;
    assert!(matches!(stale_after_disconnect, Err(Error::Conflict(_))));

    // Mint fresh attempt2 on reconnect; wrong manifest_rev (40 instead of 41) fails.
    let attempt2 = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();
    let wrong_manifest = ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt2.attempt_nonce,
            expected_manifest_rev: 40,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await;
    assert!(matches!(wrong_manifest, Err(Error::Conflict(_))));

    // Valid receipt with fresh attempt2 succeeds once.
    let accepted = ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt2.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();
    assert_eq!(accepted.expected_manifest_rev, 41);

    // Replaying attempt2 MUST fail.
    let replay = ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt2.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await;
    assert!(matches!(replay, Err(Error::Conflict(_))));

    // Fixture (d): Hibernate-resume fallback advances to generation=2;
    // generation=1 receipt does NOT authorize generation=2 paid metering!
    let gen2_blocked = ledger
        .open_paid_interval(
            tenant,
            vm,
            2,
            tenant,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(matches!(gen2_blocked, Err(Error::Conflict(_))));

    let attempt_gen2 = ledger.mint_attempt_nonce(tenant, vm, 2, 42).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 2,
            attempt_nonce: attempt_gen2.attempt_nonce,
            expected_manifest_rev: 42,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "fedcba9876543210".into(),
        })
        .await
        .unwrap();
    let gen2_paid = ledger
        .open_paid_interval(
            tenant,
            vm,
            2,
            tenant,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert_eq!(gen2_paid.cursor_start_sec, Some(0));
}

#[tokio::test]
async fn unit_atomic_sponsor_handoff_save_and_drain_and_outbox_replay() {
    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let sponsor_a = Uuid::new_v4();
    let sponsor_b = Uuid::new_v4();

    let attempt = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();

    // Sponsor A starts at cursor=0.
    ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(sponsor_a),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();

    // Atomic sponsor handoff at cursor=480s: [0, 480) closed for A, [480, NULL) opened for B.
    let handoff = ledger
        .handoff_sponsor(&SponsorHandoffRequest {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            cursor_handoff_sec: 480,
            new_sponsor_tenant_id: tenant,
            new_sponsor_user_id: Some(sponsor_b),
            rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        })
        .await
        .unwrap();
    assert_eq!(handoff.closed_interval.cursor_start_sec, Some(0));
    assert_eq!(handoff.closed_interval.cursor_end_sec, Some(480));
    assert_eq!(handoff.closed_interval.sponsor_user_id, Some(sponsor_a));
    assert_eq!(handoff.opened_interval.cursor_start_sec, Some(480));
    assert_eq!(handoff.opened_interval.cursor_end_sec, None);
    assert_eq!(handoff.opened_interval.sponsor_user_id, Some(sponsor_b));
    assert_eq!(handoff.settlement_outbox.ready_seconds, 480);

    // Cap hit at cursor=1800s triggers atomic close + platform-funded 60s save-and-drain.
    let drain = ledger
        .trigger_save_and_drain(tenant, vm, 1, tenant, Some(sponsor_b), 1800)
        .await
        .unwrap();
    assert_eq!(drain.budget_secs, FREE_SAVE_DRAIN_BUDGET_SECS);
    let closed_b = drain.closed_paid_interval.expect("paid interval closed");
    assert_eq!(closed_b.cursor_start_sec, Some(480));
    assert_eq!(closed_b.cursor_end_sec, Some(1800));
    assert_eq!(drain.save_drain_interval.kind, IntervalKind::SaveDrain);
    assert_eq!(drain.save_drain_interval.rate_microcredits_per_sec, 0);
    assert!(drain.save_drain_interval.cursor_start_sec.is_none());

    // Complete 45s save-and-drain checkpoint.
    let done_drain = ledger
        .complete_save_and_drain(tenant, vm, 1, drain.save_drain_interval.transition_id, 45)
        .await
        .unwrap();
    assert_eq!(done_drain.wall_duration_sec, Some(45));

    // Re-enqueuing the same closed interval is strictly idempotent.
    let re_enqueued = ledger.enqueue_settlement(&closed_b).await.unwrap();
    let expected_key = settlement_idempotency_key(tenant, vm, 1, closed_b.transition_id);
    assert_eq!(re_enqueued.idempotency_key, expected_key);
    assert_eq!(
        re_enqueued.id,
        drain.settlement_outbox.as_ref().unwrap().id
    );

    // Flush outbox with a transient Stripe failure, then retry: zero duplicates.
    let sink = InMemoryCreditSettlementSink::default();
    sink.fail_next_with("stripe 503").await;
    let first_pass = ledger.flush_pending_settlements(tenant, &sink).await.unwrap();
    assert_eq!(first_pass.len(), 2);
    assert_eq!(first_pass[0].status, SettlementStatus::Failed);
    assert_eq!(first_pass[1].status, SettlementStatus::Flushed);

    let second_pass = ledger.flush_pending_settlements(tenant, &sink).await.unwrap();
    assert_eq!(second_pass.len(), 1);
    assert_eq!(second_pass[0].status, SettlementStatus::Flushed);
    assert_eq!(second_pass[0].attempt_count, 2);
    assert_eq!(sink.flushed_count().await, 2);

    // Re-running flush after all rows are flushed is a no-op.
    let third_pass = ledger.flush_pending_settlements(tenant, &sink).await.unwrap();
    assert!(third_pass.is_empty());

    // Verify generation snapshot totals & that serialized JSON has zero attempt_nonce.
    let snap = ledger.summarize_generation(tenant, vm, 1).await;
    assert!(!snap.billing_active);
    assert_eq!(snap.ready_seconds_total, 1800);
    assert_eq!(snap.free_save_drain_sec, 45);
    assert_eq!(snap.latest_receipt_manifest_rev, Some(41));
    assert_eq!(snap.latest_receipt_tool.as_deref(), Some("kicad"));
    assert_eq!(
        snap.credits_charged_hundredths,
        microcredits_to_credit_hundredths(1800 * STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC)
    );
    let json = serde_json::to_string(&snap).unwrap();
    assert!(!json.contains("attempt_nonce"));
    assert!(!json.to_ascii_lowercase().contains("boat"));
}

#[tokio::test]
async fn unit_disconnect_invalidates_prior_receipt_until_fresh_reconnect_receipt_accepted() {
    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let user = Uuid::new_v4();

    // Initial connection: mint nonce #1, accept receipt, meter [0, 720).
    let attempt1 = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();
    let sub1 = ReadinessReceiptSubmission {
        tenant_id: tenant,
        vm_id: vm,
        generation: 1,
        attempt_nonce: attempt1.attempt_nonce,
        expected_manifest_rev: 41,
        tool_name: "kicad".into(),
        tool_ready_ok: true,
        cert_serial: "0123456789abcdef".into(),
    };
    ledger.accept_readiness_receipt(&sub1).await.unwrap();
    let iv1 = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    ledger
        .close_paid_interval(tenant, vm, 1, iv1.transition_id, 720)
        .await
        .unwrap();

    // Disconnect invalidates even the previously consumed attempt.
    let invalidated = ledger.invalidate_attempt_nonces(tenant, vm, 1).await;
    assert_eq!(invalidated, 1);

    // Attempting to resume paid metering before a fresh reconnect receipt MUST fail!
    let stale_open = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            720,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(
        matches!(stale_open, Err(Error::Conflict(_))),
        "open_paid_interval must be rejected after disconnect until a fresh receipt is accepted"
    );

    // Replaying the old nonce MUST still fail.
    assert!(matches!(
        ledger.accept_readiness_receipt(&sub1).await,
        Err(Error::Conflict(_))
    ));

    // Reconnect: mint fresh nonce #2, accept receipt #2 -> paid metering may now resume.
    let attempt2 = ledger.mint_attempt_nonce(tenant, vm, 1, 41).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt2.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();
    let iv2 = ledger
        .open_paid_interval(
            tenant,
            vm,
            1,
            tenant,
            Some(user),
            720,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert_eq!(iv2.cursor_start_sec, Some(720));
}

#[tokio::test]
async fn unit_cross_tenant_sponsor_is_forbidden() {
    let ledger = InMemoryCreditLedger::default();
    let tenant_a = TenantId(Uuid::new_v4());
    let tenant_b = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let user = Uuid::new_v4();

    let attempt = ledger.mint_attempt_nonce(tenant_a, vm, 1, 1).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant_a,
            vm_id: vm,
            generation: 1,
            attempt_nonce: attempt.attempt_nonce,
            expected_manifest_rev: 1,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();

    assert!(matches!(
        ledger
            .open_paid_interval(
                tenant_a,
                vm,
                1,
                tenant_b,
                Some(user),
                0,
                STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
            )
            .await,
        Err(Error::Forbidden)
    ));
    let now = OffsetDateTime::now_utc();
    assert!(matches!(
        ledger
            .record_free_interval(
                tenant_a,
                vm,
                1,
                tenant_b,
                Some(user),
                IntervalKind::Outage,
                now,
                Some(now + Duration::seconds(10)),
            )
            .await,
        Err(Error::Forbidden)
    ));

    ledger
        .open_paid_interval(
            tenant_a,
            vm,
            1,
            tenant_a,
            Some(user),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    assert!(matches!(
        ledger
            .handoff_sponsor(&SponsorHandoffRequest {
                tenant_id: tenant_a,
                vm_id: vm,
                generation: 1,
                cursor_handoff_sec: 60,
                new_sponsor_tenant_id: tenant_b,
                new_sponsor_user_id: Some(user),
                rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
            })
            .await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        ledger
            .trigger_save_and_drain(tenant_a, vm, 1, tenant_b, Some(user), 60)
            .await,
        Err(Error::Forbidden)
    ));
}

#[tokio::test]
async fn unit_credit_account_reservation_cap_and_sponsor_authorization() {
    let ledger = InMemoryCreditLedger::default();
    let tenant_a = TenantId(Uuid::new_v4());
    let tenant_b = TenantId(Uuid::new_v4());
    let user = Uuid::new_v4();

    // 450 credits balance, 200 credits monthly cap, 175 credits already spent -> 25 credits cap remaining.
    let acct = ledger
        .upsert_credit_account(
            tenant_a,
            user,
            450 * bp_ent_relay::MICROCREDITS_PER_CREDIT,
            Some(200 * bp_ent_relay::MICROCREDITS_PER_CREDIT),
            175 * bp_ent_relay::MICROCREDITS_PER_CREDIT,
        )
        .await
        .unwrap();
    assert_eq!(acct.available_microcredits, 450 * bp_ent_relay::MICROCREDITS_PER_CREDIT);
    assert_eq!(acct.cap_remaining_microcredits, Some(25 * bp_ent_relay::MICROCREDITS_PER_CREDIT));

    // Reserving 20 credits succeeds; leaves 5 credits cap remaining.
    let reserved = ledger
        .reserve_credits(tenant_a, user, 20 * bp_ent_relay::MICROCREDITS_PER_CREDIT)
        .await
        .unwrap();
    assert_eq!(reserved.reserved_microcredits, 20 * bp_ent_relay::MICROCREDITS_PER_CREDIT);
    assert_eq!(reserved.cap_remaining_microcredits, Some(5 * bp_ent_relay::MICROCREDITS_PER_CREDIT));

    // Reserving another 10 credits exceeds monthly cap -> Conflict.
    assert!(matches!(
        ledger
            .reserve_credits(tenant_a, user, 10 * bp_ent_relay::MICROCREDITS_PER_CREDIT)
            .await,
        Err(Error::Conflict(_))
    ));

    // Sponsor authorization rejects cross-tenant and insufficient cap, passes within cap.
    assert!(matches!(
        ledger
            .authorize_sponsor(tenant_a, tenant_b, user, bp_ent_relay::MICROCREDITS_PER_CREDIT)
            .await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        ledger
            .authorize_sponsor(tenant_a, tenant_a, user, 10 * bp_ent_relay::MICROCREDITS_PER_CREDIT)
            .await,
        Err(Error::Conflict(_))
    ));
    let auth = ledger
        .authorize_sponsor(tenant_a, tenant_a, user, 5 * bp_ent_relay::MICROCREDITS_PER_CREDIT)
        .await
        .unwrap();
    assert_eq!(auth.user_id, user);

    // Releasing reservation restores cap remaining to 25 credits.
    let released = ledger
        .release_reservation(tenant_a, user, 20 * bp_ent_relay::MICROCREDITS_PER_CREDIT)
        .await
        .unwrap();
    assert_eq!(released.reserved_microcredits, 0);
    assert_eq!(released.cap_remaining_microcredits, Some(25 * bp_ent_relay::MICROCREDITS_PER_CREDIT));
}

#[test]
fn migration_0207_and_0208_static_rls_and_schema_contract() {
    let m0207 = include_str!("../migrations/0207_microvm_hosts_and_tiers.sql");
    assert!(m0207.contains("CREATE ROLE bp_scheduler NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"));
    assert!(m0207.contains("ADD COLUMN vm_tier text NOT NULL DEFAULT 'cloud_workspace'"));
    assert!(m0207.contains("ADD COLUMN arch text NOT NULL DEFAULT 'x86_64'"));
    assert!(m0207.contains("ADD COLUMN host_id uuid"));
    assert!(m0207.contains("ADD COLUMN s3_manifest_rev bigint NOT NULL DEFAULT 0"));
    assert!(m0207.contains("ADD COLUMN workspace_generation bigint NOT NULL DEFAULT 1"));
    assert!(m0207.contains("ALTER TABLE microvm_hosts ENABLE ROW LEVEL SECURITY"));
    assert!(m0207.contains("ALTER TABLE microvm_hosts FORCE ROW LEVEL SECURITY"));
    assert!(m0207.contains("REVOKE ALL ON microvm_hosts FROM PUBLIC"));
    assert!(m0207.contains("REVOKE ALL ON microvm_hosts FROM bp_app"));
    assert!(m0207.contains("GRANT SELECT, INSERT, UPDATE, DELETE ON microvm_hosts TO bp_scheduler"));
    assert!(!m0207.contains("TO bp_app"));

    let m0208 = include_str!("../migrations/0208_workspace_credit_ledger.sql");
    assert!(m0208.contains("CREATE EXTENSION IF NOT EXISTS btree_gist"));
    assert!(m0208.contains("int8range(cursor_start_sec, cursor_end_sec, '[)') WITH &&"));
    assert!(m0208.contains("WHERE (kind = 'paid')"));
    assert!(m0208.contains("tool_ready_ok         boolean NOT NULL CHECK (tool_ready_ok = true)"));
    assert!(m0208.contains("UNIQUE (tenant_id, vm_id, generation, attempt_nonce)"));
    assert!(m0208.contains("UNIQUE (tenant_id, idempotency_key)"));
    assert_eq!(
        m0208.matches("CHECK (sponsor_tenant_id = tenant_id)").count(),
        2,
        "0208 must enforce CHECK (sponsor_tenant_id = tenant_id) on both workspace_meter_intervals and workspace_settlement_outbox"
    );
    for table in [
        "workspace_meter_intervals",
        "workspace_readiness_attempts",
        "workspace_readiness_receipts",
        "workspace_settlement_outbox",
        "workspace_credit_accounts",
    ] {
        assert!(
            m0208.contains(&format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")),
            "{table} missing ENABLE RLS"
        );
        assert!(
            m0208.contains(&format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY")),
            "{table} missing FORCE RLS"
        );
        assert!(
            m0208.contains(&format!("GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO bp_app")),
            "{table} missing bp_app grant"
        );
    }

    let m0209 = include_str!("../migrations/0209_workspace_generation_reservations.sql");
    assert!(m0209.contains("CHECK (sponsor_tenant_id = tenant_id)"));
    assert!(m0209.contains("CREATE UNIQUE INDEX workspace_gen_res_one_active"));
    assert!(m0209.contains("ALTER TABLE workspace_generation_reservations ENABLE ROW LEVEL SECURITY"));
    assert!(m0209.contains("ALTER TABLE workspace_generation_reservations FORCE ROW LEVEL SECURITY"));
    assert!(m0209.contains("GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_generation_reservations TO bp_app"));
}

#[tokio::test]
async fn unit_atomic_wake_generation_reservation_and_sponsor_handoff_transfer() {
    use bp_ent_relay::credit_ledger::{
        ReservationStatus, SponsorHandoffWithReservationRequest,
    };

    let ledger = InMemoryCreditLedger::default();
    let tenant = TenantId(Uuid::new_v4());
    let vm = Uuid::new_v4();
    let sponsor_a = Uuid::new_v4();
    let sponsor_b = Uuid::new_v4();
    let cr = bp_ent_relay::MICROCREDITS_PER_CREDIT;

    ledger.seed_vm_generation(tenant, vm, 1, 41).await;
    ledger
        .upsert_credit_account(tenant, sponsor_a, 100 * cr, Some(100 * cr), 0)
        .await
        .unwrap();
    ledger
        .upsert_credit_account(tenant, sponsor_b, 200 * cr, Some(150 * cr), 0)
        .await
        .unwrap();

    // Stale expected_generation=99 must be rejected without touching balance.
    assert!(matches!(
        ledger
            .wake_reserve_generation(tenant, vm, 99, sponsor_a, 20 * cr)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(ledger.get_credit_account(tenant, sponsor_a).await.reserved_microcredits, 0);

    // Valid wake advances generation 1 -> 2 and reserves 20 credits atomically.
    let wake = ledger
        .wake_reserve_generation(tenant, vm, 1, sponsor_a, 20 * cr)
        .await
        .unwrap();
    assert_eq!(wake.generation, 2);
    assert_eq!(wake.s3_manifest_rev, 41);
    assert_eq!(wake.reservation.status, ReservationStatus::Active);
    assert_eq!(wake.account.reserved_microcredits, 20 * cr);

    // Accept readiness receipt on generation=2 and open paid interval [0, NULL).
    let attempt = ledger.mint_attempt_nonce(tenant, vm, 2, 41).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id: vm,
            generation: 2,
            attempt_nonce: attempt.attempt_nonce,
            expected_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();
    ledger
        .open_paid_interval(
            tenant,
            vm,
            2,
            tenant,
            Some(sponsor_a),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();

    // Atomic sponsor handoff with reservation transfer at cursor=300s:
    // consumes sponsor B's 30 cr reservation, releases sponsor A's 20 cr reservation,
    // closes [0, 300) for A, opens [300, NULL) for B.
    let xfer = ledger
        .handoff_sponsor_with_reservation(&SponsorHandoffWithReservationRequest {
            tenant_id: tenant,
            vm_id: vm,
            generation: 2,
            cursor_handoff_sec: 300,
            new_sponsor_tenant_id: tenant,
            new_sponsor_user_id: sponsor_b,
            reserve_microcredits: 30 * cr,
            rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        })
        .await
        .unwrap();
    assert_eq!(xfer.handoff.closed_interval.cursor_end_sec, Some(300));
    assert_eq!(xfer.handoff.opened_interval.cursor_start_sec, Some(300));
    assert_eq!(xfer.handoff.opened_interval.sponsor_user_id, Some(sponsor_b));
    assert_eq!(xfer.released_reservation.unwrap().status, ReservationStatus::Released);
    assert_eq!(xfer.active_reservation.sponsor_user_id, sponsor_b);
    assert_eq!(xfer.new_sponsor_account.reserved_microcredits, 30 * cr);
    assert_eq!(ledger.get_credit_account(tenant, sponsor_a).await.reserved_microcredits, 0);

    // Releasing generation reservation on sleep restores sponsor B's reserved credits to 0.
    let rel = ledger
        .release_generation_reservation(tenant, vm, 2)
        .await
        .unwrap()
        .expect("active reservation released");
    assert_eq!(rel.status, ReservationStatus::Released);
    assert_eq!(ledger.get_credit_account(tenant, sponsor_b).await.reserved_microcredits, 0);
}

// ============================================================================
// Real Postgres integration tests (run when BP_TEST_ADMIN_DATABASE_URL is set)
// ============================================================================

#[tokio::test]
async fn pg_credit_ledger_overlap_nonce_handoff_save_drain_and_outbox() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("acme-hw").await;
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();
    let vm_id = Uuid::new_v4();

    // Seed a Cloud Workspace VM in boat_vms (with new 0207 columns).
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, vm_tier, arch, s3_manifest_rev, workspace_generation)
         VALUES ($1, $2, 'kicad-bench', 'cloud_workspace', 'x86_64', 41, 1)",
    )
    .bind(vm_id)
    .bind(tenant.0)
    .execute(tdb.admin_pool())
    .await
    .unwrap();

    let ledger = WorkspaceCreditLedger::new(tdb.app_ctx().db);

    // 1. Paid interval before any readiness receipt must fail.
    let err = ledger
        .open_paid_interval(
            tenant,
            vm_id,
            1,
            tenant,
            Some(user_a),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(matches!(err, Err(Error::Conflict(_))));

    // 2. Mint nonce, disconnect invalidates it, stale submission fails.
    let attempt1 = ledger.mint_attempt_nonce(tenant, vm_id, 1, 41).await.unwrap();
    let inv = ledger.invalidate_attempt_nonces(tenant, vm_id, 1).await.unwrap();
    assert_eq!(inv, 1);
    assert!(matches!(
        ledger
            .accept_readiness_receipt(&ReadinessReceiptSubmission {
                tenant_id: tenant,
                vm_id,
                generation: 1,
                attempt_nonce: attempt1.attempt_nonce,
                expected_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: "0123456789abcdef".into(),
            })
            .await,
        Err(Error::Conflict(_))
    ));

    // 3. Mint fresh nonce, accept once, replay rejected.
    let attempt2 = ledger.mint_attempt_nonce(tenant, vm_id, 1, 41).await.unwrap();
    let sub = ReadinessReceiptSubmission {
        tenant_id: tenant,
        vm_id,
        generation: 1,
        attempt_nonce: attempt2.attempt_nonce,
        expected_manifest_rev: 41,
        tool_name: "kicad".into(),
        tool_ready_ok: true,
        cert_serial: "0123456789abcdef".into(),
    };
    ledger.accept_readiness_receipt(&sub).await.unwrap();
    assert!(matches!(
        ledger.accept_readiness_receipt(&sub).await,
        Err(Error::Conflict(_))
    ));

    // 4. Open paid interval [0, NULL), verify overlapping open interval hits Postgres btree_gist (23P01 -> Conflict).
    ledger
        .open_paid_interval(
            tenant,
            vm_id,
            1,
            tenant,
            Some(user_a),
            0,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap();
    let overlap_err = ledger
        .open_paid_interval(
            tenant,
            vm_id,
            1,
            tenant,
            Some(user_b),
            100,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await;
    assert!(
        matches!(overlap_err, Err(Error::Conflict(_))),
        "expected Conflict from Postgres btree_gist exclusion, got {overlap_err:?}"
    );

    // 5. Atomic sponsor handoff at cursor=480s.
    let handoff = ledger
        .handoff_sponsor(&SponsorHandoffRequest {
            tenant_id: tenant,
            vm_id,
            generation: 1,
            cursor_handoff_sec: 480,
            new_sponsor_tenant_id: tenant,
            new_sponsor_user_id: Some(user_b),
            rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        })
        .await
        .unwrap();
    assert_eq!(handoff.closed_interval.cursor_end_sec, Some(480));
    assert_eq!(handoff.opened_interval.cursor_start_sec, Some(480));

    // 6. Cap exhaustion -> free 60s save-and-drain.
    let drain = ledger
        .trigger_save_and_drain(tenant, vm_id, 1, tenant, Some(user_b), 1800)
        .await
        .unwrap();
    assert_eq!(drain.budget_secs, FREE_SAVE_DRAIN_BUDGET_SECS);
    ledger
        .complete_save_and_drain(tenant, vm_id, 1, drain.save_drain_interval.transition_id, 45)
        .await
        .unwrap();

    // 6b. Disconnect invalidates the consumed receipt: open_paid_interval must be rejected until a fresh nonce+receipt is accepted.
    assert!(ledger.invalidate_attempt_nonces(tenant, vm_id, 1).await.unwrap() >= 1);
    assert!(matches!(
        ledger
            .open_paid_interval(
                tenant,
                vm_id,
                1,
                tenant,
                Some(user_b),
                1800,
                STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
            )
            .await,
        Err(Error::Conflict(_))
    ));
    // Cross-tenant sponsor must be Forbidden.
    assert!(matches!(
        ledger
            .open_paid_interval(
                tenant,
                vm_id,
                1,
                TenantId(Uuid::new_v4()),
                Some(user_b),
                1800,
                STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
            )
            .await,
        Err(Error::Forbidden)
    ));

    // 7. Outbox idempotent flush against Postgres.
    let sink = InMemoryCreditSettlementSink::default();
    let flushed = ledger.flush_pending_settlements(tenant, &sink).await.unwrap();
    assert_eq!(flushed.len(), 2);
    assert!(flushed.iter().all(|e| e.status == SettlementStatus::Flushed));
    assert_eq!(sink.flushed_count().await, 2);

    // 8. Summarize generation.
    let snap = ledger.summarize_generation(tenant, vm_id, 1).await.unwrap();
    assert_eq!(snap.ready_seconds_total, 1800);
    assert_eq!(snap.free_save_drain_sec, 45);
    assert!(!snap.billing_active);
}

// ============================================================================
// Settlement debit, grants and period rollover (migration 0210)
// ============================================================================

async fn seed_metered_vm(tdb: &TestDb, tenant: TenantId, owner: Uuid) -> Uuid {
    let vm_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, vm_tier, arch)
         VALUES ($1, $2, 'ws', $3, 'cloud_workspace', 'x86_64')",
    )
    .bind(vm_id)
    .bind(tenant.0)
    .bind(owner)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    vm_id
}

#[tokio::test]
async fn reservation_publishes_and_releases_only_its_own_boot() {
    use bp_ent_core::Role;
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let tenant = tdb.tenant("boot").await;
    let owner = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let vm = seed_metered_vm(&tdb, tenant, owner).await;
    let ledger = WorkspaceCreditLedger::new(tdb.app_ctx().db);
    ledger.upsert_credit_account(tenant, owner, 3_000_000, None, 0).await.unwrap();
    let boot = || async {
        sqlx::query_as::<_, (i64, String, bool, bool)>(
            "SELECT workspace_generation, state, started_at IS NOT NULL, stopped_at IS NOT NULL
               FROM boat_vms WHERE tenant_id=$1 AND id=$2",
        )
        .bind(tenant.0)
        .bind(vm)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap()
    };
    let first = ledger.wake_reserve_generation(tenant, vm, 1, owner, 1_000_000).await.unwrap();
    assert_eq!(boot().await, (first.generation, "running".into(), true, false));
    // A running, credit-backed boot must not also consume the minute cap.
    sqlx::query("UPDATE boat_vms SET started_at=now()-interval '2 minutes' WHERE id=$1")
        .bind(vm).execute(tdb.admin_pool()).await.unwrap();
    let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
    assert_eq!(bp_ent_relay::guard::seconds_used(&mut tx, tenant).await.unwrap(), 0);
    tx.commit().await.unwrap();
    assert!(ledger.wake_reserve_generation(tenant, vm, first.generation, owner, 1_000_000).await.is_err());
    ledger.release_generation_reservation(tenant, vm, first.generation).await.unwrap().unwrap();
    assert_eq!(boot().await, (first.generation, "stopped".into(), false, true));
    let next = ledger.wake_reserve_generation(tenant, vm, first.generation, owner, 1_000_000).await.unwrap();
    assert!(ledger.release_generation_reservation(tenant, vm, first.generation).await.unwrap().is_none());
    assert_eq!(boot().await, (next.generation, "running".into(), true, false));
    tdb.cleanup().await;
}

/// Mint + accept a readiness receipt and open the paid interval at `cursor`.
async fn become_ready(
    ledger: &WorkspaceCreditLedger,
    tenant: TenantId,
    vm_id: Uuid,
    generation: i64,
    sponsor: Uuid,
    cursor: i64,
) -> Uuid {
    let attempt = ledger.mint_attempt_nonce(tenant, vm_id, generation, 0).await.unwrap();
    ledger
        .accept_readiness_receipt(&ReadinessReceiptSubmission {
            tenant_id: tenant,
            vm_id,
            generation,
            attempt_nonce: attempt.attempt_nonce,
            expected_manifest_rev: 0,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: "0123456789abcdef".into(),
        })
        .await
        .unwrap();
    ledger
        .open_paid_interval(
            tenant,
            vm_id,
            generation,
            tenant,
            Some(sponsor),
            cursor,
            STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await
        .unwrap()
        .transition_id
}

#[tokio::test]
async fn pg_closed_paid_interval_debits_sponsor_once_and_release_returns_only_the_rest() {
    use bp_ent_core::Role;
    use bp_ent_relay::credit_ledger::CreditGrantKind;
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("debit").await;
    let owner = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let vm_id = seed_metered_vm(&tdb, tenant, owner).await;
    let ledger = WorkspaceCreditLedger::new(tdb.app_ctx().db);
    let cr = 1_000_000_i64;
    let rate = STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC;

    ledger
        .grant_credits(tenant, owner, 50 * cr, CreditGrantKind::AdminGrant, None, None, "seed-owner-50")
        .await
        .unwrap();
    let wake = ledger.wake_reserve_generation(tenant, vm_id, 1, owner, 20 * cr).await.unwrap();
    assert_eq!(wake.account.available_microcredits, 30 * cr);

    // 900 ready seconds, then a reconnect closes the interval.
    let t1 = become_ready(&ledger, tenant, vm_id, wake.generation, owner, 0).await;
    let (closed, outbox) = ledger
        .close_paid_interval(tenant, vm_id, wake.generation, t1, 900)
        .await
        .unwrap();
    let charge1 = 900 * rate;
    assert_eq!(outbox.microcredits_charged, charge1);
    let acct = ledger.get_credit_account(tenant, owner).await.unwrap();
    assert_eq!(acct.balance_microcredits, 50 * cr - charge1, "spend leaves the balance");
    assert_eq!(acct.reserved_microcredits, 20 * cr - charge1, "and leaves the reservation");
    assert_eq!(acct.spent_this_period_microcredits, charge1);
    assert_eq!(acct.available_microcredits, 30 * cr, "unreserved balance is untouched mid-session");

    // Re-enqueueing the same interval (retry) never debits twice.
    ledger.enqueue_settlement(&closed).await.unwrap();
    assert_eq!(ledger.get_credit_account(tenant, owner).await.unwrap(), acct);
    let debited: i64 = sqlx::query_scalar(
        "SELECT microcredits_debited FROM workspace_settlement_outbox WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(outbox.id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(debited, charge1);

    // Second ready stretch under the same reservation, then sleep.
    let t2 = become_ready(&ledger, tenant, vm_id, wake.generation, owner, 900).await;
    ledger.close_paid_interval(tenant, vm_id, wake.generation, t2, 1000).await.unwrap();
    let total = 1000 * rate;
    ledger.release_generation_reservation(tenant, vm_id, wake.generation).await.unwrap().unwrap();
    let asleep = ledger.get_credit_account(tenant, owner).await.unwrap();
    assert_eq!(asleep.balance_microcredits, 50 * cr - total);
    assert_eq!(asleep.reserved_microcredits, 0, "release returns exactly the unsettled remainder");
    assert_eq!(asleep.available_microcredits, 50 * cr - total);
    assert_eq!(asleep.spent_this_period_microcredits, total);

    // The next wake reserves against what is actually left.
    assert!(matches!(
        ledger.wake_reserve_generation(tenant, vm_id, wake.generation, owner, 50 * cr).await,
        Err(Error::Conflict(_))
    ));
    tdb.cleanup().await;
}

#[tokio::test]
async fn pg_handoff_debits_outgoing_sponsor_and_delete_settles_the_open_interval() {
    use bp_ent_core::Role;
    use bp_ent_relay::credit_ledger::{CreditGrantKind, SponsorHandoffWithReservationRequest};
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("handoff-debit").await;
    let a = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let b = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let vm_id = seed_metered_vm(&tdb, tenant, a).await;
    let db = tdb.app_ctx().db;
    let ledger = WorkspaceCreditLedger::new(db.clone());
    let cr = 1_000_000_i64;
    let rate = STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC;
    for (user, key) in [(a, "seed-a-000"), (b, "seed-b-000")] {
        ledger
            .grant_credits(tenant, user, 50 * cr, CreditGrantKind::AdminGrant, None, None, key)
            .await
            .unwrap();
    }
    // A also sponsors something else: that reservation must survive untouched.
    ledger.reserve_credits(tenant, a, 5 * cr).await.unwrap();

    let wake = ledger.wake_reserve_generation(tenant, vm_id, 1, a, 20 * cr).await.unwrap();
    become_ready(&ledger, tenant, vm_id, wake.generation, a, 0).await;
    ledger
        .handoff_sponsor_with_reservation(&SponsorHandoffWithReservationRequest {
            tenant_id: tenant,
            vm_id,
            generation: wake.generation,
            cursor_handoff_sec: 600,
            new_sponsor_tenant_id: tenant,
            new_sponsor_user_id: b,
            reserve_microcredits: 10 * cr,
            rate_microcredits_per_sec: rate,
        })
        .await
        .unwrap();
    let a_acct = ledger.get_credit_account(tenant, a).await.unwrap();
    assert_eq!(a_acct.balance_microcredits, 50 * cr - 600 * rate);
    assert_eq!(a_acct.reserved_microcredits, 5 * cr, "only this generation's reservation is released");
    assert_eq!(a_acct.spent_this_period_microcredits, 600 * rate);
    let b_acct = ledger.get_credit_account(tenant, b).await.unwrap();
    assert_eq!((b_acct.balance_microcredits, b_acct.reserved_microcredits), (50 * cr, 10 * cr));

    // Deleting the workspace closes B's open interval, debits it, frees the rest.
    let mut tx = db.tenant_tx(tenant).await.unwrap();
    WorkspaceCreditLedger::close_open_metering_for_vm_tx(&mut tx, tenant, vm_id).await.unwrap();
    tx.commit().await.unwrap();
    let b_acct = ledger.get_credit_account(tenant, b).await.unwrap();
    assert_eq!(b_acct.reserved_microcredits, 0);
    assert!(b_acct.balance_microcredits < 50 * cr && b_acct.balance_microcredits >= 40 * cr);
    assert_eq!(b_acct.spent_this_period_microcredits, 50 * cr - b_acct.balance_microcredits);
    let (charged, debited): (i64, i64) = sqlx::query_as(
        "SELECT sum(microcredits_charged)::bigint, sum(microcredits_debited)::bigint
           FROM workspace_settlement_outbox WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(charged, debited, "every charged microcredit was taken from a sponsor");
    tdb.cleanup().await;
}

#[tokio::test]
async fn pg_grants_are_additive_idempotent_tenant_bound_and_cannot_claw_back_reserved() {
    use bp_ent_core::Role;
    use bp_ent_relay::credit_ledger::CreditGrantKind::AdminGrant;
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("grants").await;
    let other_tenant = tdb.tenant("grants-other").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await.user_id.0;
    let user = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let outsider = tdb.user(other_tenant, Role::Engineer).await.user_id.0;
    let ledger = WorkspaceCreditLedger::new(tdb.app_ctx().db);
    let cr = 1_000_000_i64;

    let first = ledger
        .grant_credits(tenant, user, 30 * cr, AdminGrant, Some("pilot"), Some(admin), "grant-0001")
        .await
        .unwrap();
    assert!(first.applied);
    assert_eq!(first.account.balance_microcredits, 30 * cr);
    let replay = ledger
        .grant_credits(tenant, user, 30 * cr, AdminGrant, Some("pilot"), Some(admin), "grant-0001")
        .await
        .unwrap();
    assert!(!replay.applied);
    assert_eq!(replay.account.balance_microcredits, 30 * cr);
    // Same key, different grant: refused rather than silently ignored.
    assert!(matches!(
        ledger.grant_credits(tenant, user, 99 * cr, AdminGrant, None, Some(admin), "grant-0001").await,
        Err(Error::Conflict(_))
    ));
    let second = ledger
        .grant_credits(tenant, user, 20 * cr, AdminGrant, None, Some(admin), "grant-0002")
        .await
        .unwrap();
    assert_eq!(second.account.balance_microcredits, 50 * cr, "grants add, never overwrite");

    // Someone from another tenant is not a member here.
    assert!(matches!(
        ledger.grant_credits(tenant, outsider, cr, AdminGrant, None, Some(admin), "grant-0003").await,
        Err(Error::NotFound)
    ));
    for bad in [("short", cr), ("grant-0004", 0)] {
        assert!(matches!(
            ledger.grant_credits(tenant, user, bad.1, AdminGrant, None, None, bad.0).await,
            Err(Error::Invalid(_))
        ));
    }

    // Clawback: allowed down to what is reserved, not below.
    ledger.reserve_credits(tenant, user, 40 * cr).await.unwrap();
    assert!(matches!(
        ledger.grant_credits(tenant, user, -11 * cr, AdminGrant, None, Some(admin), "claw-0001").await,
        Err(Error::Conflict(_))
    ));
    let clawed = ledger
        .grant_credits(tenant, user, -10 * cr, AdminGrant, None, Some(admin), "claw-0002")
        .await
        .unwrap();
    assert_eq!(clawed.account.balance_microcredits, 40 * cr);
    assert_eq!(clawed.account.available_microcredits, 0);
    // The refused clawback left no grant row behind.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_credit_grants WHERE tenant_id = $1")
        .bind(tenant.0)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap();
    assert_eq!(rows, 3);
    tdb.cleanup().await;
}

#[tokio::test]
async fn pg_monthly_cap_counts_real_spend_and_rolls_over_each_month() {
    use bp_ent_core::Role;
    use bp_ent_relay::credit_ledger::CreditGrantKind::AdminGrant;
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("cap").await;
    let user = tdb.user(tenant, Role::Engineer).await.user_id.0;
    let vm_id = seed_metered_vm(&tdb, tenant, user).await;
    let db = tdb.app_ctx().db;
    let ledger = WorkspaceCreditLedger::new(db.clone());
    let cr = 1_000_000_i64;
    let rate = STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC;
    ledger.grant_credits(tenant, user, 100 * cr, AdminGrant, None, None, "seed-cap-01").await.unwrap();
    let mut tx = db.tenant_tx(tenant).await.unwrap();
    WorkspaceCreditLedger::set_monthly_cap_tx(&mut tx, tenant, user, Some(15 * cr)).await.unwrap();
    tx.commit().await.unwrap();

    // Spend 900 s (~10 credits) of a 12-credit session.
    let wake = ledger.wake_reserve_generation(tenant, vm_id, 1, user, 12 * cr).await.unwrap();
    let t = become_ready(&ledger, tenant, vm_id, wake.generation, user, 0).await;
    ledger.close_paid_interval(tenant, vm_id, wake.generation, t, 900).await.unwrap();
    ledger.release_generation_reservation(tenant, vm_id, wake.generation).await.unwrap();
    let acct = ledger.get_credit_account(tenant, user).await.unwrap();
    assert_eq!(acct.cap_remaining_microcredits, Some(15 * cr - 900 * rate));
    // Plenty of balance, but the cap now refuses another 12-credit session.
    assert!(matches!(
        ledger.wake_reserve_generation(tenant, vm_id, wake.generation, user, 12 * cr).await,
        Err(Error::Conflict(_))
    ));

    // A new calendar month: spend starts from zero, balance does not come back.
    sqlx::query(
        "UPDATE workspace_credit_accounts SET period_started_at = period_started_at - interval '1 month'
          WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant.0)
    .bind(user)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    let rolled = ledger.get_credit_account(tenant, user).await.unwrap();
    assert_eq!(rolled.spent_this_period_microcredits, 0);
    assert_eq!(rolled.balance_microcredits, 100 * cr - 900 * rate);
    let again = ledger.wake_reserve_generation(tenant, vm_id, wake.generation, user, 12 * cr).await.unwrap();
    assert_eq!(again.account.spent_this_period_microcredits, 0);
    assert_eq!(again.account.cap_remaining_microcredits, Some(3 * cr));
    tdb.cleanup().await;
}
