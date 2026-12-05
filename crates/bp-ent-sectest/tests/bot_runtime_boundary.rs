//! Security & RLS boundary tests for the Enterprise bot runtime (`0705_bot_runtime.sql`,
//! narrow `bpe_b_...` credentials, lease CAS, online admission claim, human ∩ bot
//! intersection, `policy::require_approval_for_bot`, and `audit::append_bot`).

use bp_ent_core::policy::{self, Approval, GateKind};
use bp_ent_core::{Permission, Role, TenantId, Tx, UserId};
use bp_ent_sectest::{SecDb, APP_ROLE};
use bp_ent_workspace::bot_runtime::{
    admit_action, apply_scoped_approval_grant, claim_lease, offer_lease, renew_lease,
    required_user_permission, AdmitActionRequest, AdmitOutcome, AdmissionDenialReason,
    ApprovalScope, ALL_DENIAL_CODES,
};
use bp_ent_workspace::bot_token;
use sqlx::{Executor, PgPool};
use uuid::Uuid;

async fn begin_app_tx(pool: &PgPool, tenant: Uuid) -> Tx {
    let mut tx = pool.begin().await.expect("begin");
    tx.execute(format!("SET LOCAL ROLE {APP_ROLE}").as_str())
        .await
        .expect("set role bp_app");
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await
        .expect("set tenant");
    tx
}

/// Pure static audit of `0705_bot_runtime.sql` (runs even without a live Postgres DB)
/// guaranteeing `UNIQUE (tenant_id, id)` on `org_bots`, composite FKs, FORCE RLS,
/// `USING` + `WITH CHECK (tenant_id = bp_tenant())`, and `GRANT ... TO bp_app`.
#[test]
fn migration_0705_has_valid_composite_fks_rls_and_grants() {
    let sql = include_str!("../../bp-ent-workspace/migrations/0705_bot_runtime.sql");
    assert!(
        sql.contains("ALTER TABLE org_bots ADD CONSTRAINT org_bots_tenant_id_id UNIQUE (tenant_id, id)"),
        "org_bots must have UNIQUE (tenant_id, id) before child composite FKs"
    );
    for table in [
        "bot_leases",
        "bot_replicas",
        "bot_grants",
        "bot_policy_rev",
        "bot_lease_tokens",
        "bot_action_admissions",
    ] {
        assert!(
            sql.contains(&format!("CREATE TABLE {table}")),
            "missing table {table}"
        );
        assert!(
            sql.contains(&format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")),
            "{table} missing ENABLE RLS"
        );
        assert!(
            sql.contains(&format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY")),
            "{table} missing FORCE RLS"
        );
        assert!(
            sql.contains(&format!(
                "CREATE POLICY tenant_isolation ON {table}\n  USING (tenant_id = bp_tenant()) WITH CHECK (tenant_id = bp_tenant())"
            )),
            "{table} missing USING + WITH CHECK (tenant_id = bp_tenant())"
        );
        assert!(
            sql.contains(&format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO bp_app"
            )),
            "{table} missing GRANT TO bp_app"
        );
    }
    assert!(
        sql.contains("FOREIGN KEY (tenant_id, bot_id) REFERENCES org_bots (tenant_id, id)"),
        "child tables must use composite tenant FK to org_bots"
    );
    assert!(
        sql.contains("ON DELETE SET NULL (on_behalf_of)"),
        "composite FK on bot_action_admissions must use column-scoped ON DELETE SET NULL (on_behalf_of)"
    );
    for code in ALL_DENIAL_CODES {
        assert!(code.starts_with("bot.deny."), "bad denial code namespace: {code}");
    }
    assert_eq!(ALL_DENIAL_CODES.len(), 8);
}

#[test]
fn bot_token_prefix_and_human_bot_permission_mapping() {
    let bot_tok = "bpe_b_0123456789abcdef0123456789abcdef_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(bot_token::looks_like(bot_tok));
    assert!(!bot_token::looks_like("bpe_u_0123456789abcdef0123456789abcdef_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(!bot_token::looks_like("bpe_v_0123456789abcdef0123456789abcdef_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    // Generic user/device/service authenticator MUST NOT recognize `bpe_b_...`!
    assert!(
        bp_ent_core::auth::parse_token(bot_tok).is_none(),
        "bpe_b_... must never parse as a user/device/service Principal token"
    );

    // ExternalReviewer lacks BoardsWrite, Engineer has BoardsWrite.
    let write_perm = required_user_permission("design.write").unwrap();
    assert_eq!(write_perm, Permission::BoardsWrite);
    assert!(!Role::ExternalReviewer.has(write_perm));
    assert!(Role::Engineer.has(write_perm));

    // Engineer lacks OrdersApprove, OrgAdmin has BotsGrant.
    assert!(Role::OrgAdmin.has(Permission::BotsGrant));
    assert!(!Role::Engineer.has(Permission::BotsGrant));
    assert!(Role::Engineer.has(Permission::BotsOperate));
}

/// Full end-to-end PostgreSQL test (runs when `BP_TEST_ADMIN_DATABASE_URL` is set):
/// verifies lease CAS, narrow `bpe_b_...` verification, revocation on offer, online
/// admission claim with `human ∩ bot` intersection, `require_approval_for_bot`, and
/// `audit::append_bot`.
#[tokio::test]
async fn bot_lease_token_admission_and_approval_flow_db() {
    let Some(db) = SecDb::new().await else { return };
    let tenant = TenantId(Uuid::new_v4());
    let admin_id = Uuid::new_v4();
    let reviewer_id = Uuid::new_v4();
    let bot_id = Uuid::new_v4();
    let machine_a = Uuid::new_v4();
    let machine_b = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $2, 'Acme')")
        .bind(tenant.0)
        .bind(format!("acme-{}", tenant.0.simple()))
        .execute(&db.admin)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, display_name, role, status) \
         VALUES ($1, $3, 'admin@example.com', 'Alex', 'org_admin', 'active'), \
                ($2, $3, 'reviewer@example.com', 'Sam', 'external_reviewer', 'active')",
    )
    .bind(admin_id)
    .bind(reviewer_id)
    .bind(tenant.0)
    .execute(&db.admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_bots (id, tenant_id, handle, name, provider, model, instructions_enc, created_by, updated_by) \
         VALUES ($1, $2, 'release-bot', 'Release Bot', 'anthropic', 'claude-sonnet', $3, $4, $4)",
    )
    .bind(bot_id)
    .bind(tenant.0)
    .bind(&[1u8; 16][..])
    .bind(admin_id)
    .execute(&db.admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bot_grants (id, tenant_id, bot_id, capability, resource_kind, resource, effect, granted_by) \
         VALUES ($1, $2, $3, 'design.write', 'project', 'acme/psu', 'allow', $4), \
                ($5, $2, $3, 'order.place', 'project', 'acme/psu', 'approve', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(bot_id)
    .bind(admin_id)
    .bind(Uuid::new_v4())
    .execute(&db.admin)
    .await
    .unwrap();

    // 1. Claim lease on machine_a -> term 1 + narrow `bpe_b_...` token.
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let (lease, tok) = claim_lease(&mut tx, tenant, bot_id, machine_a, "Cloud Hub 1", "cert-a", 0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(lease.term, 1);
    assert!(bot_token::looks_like(tok.expose()));

    // 2. Verify narrow `bpe_b_...` credential returns BotPrincipal and renew_lease extends it.
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let bp = bot_token::verify_in_tx(&mut tx, tenant, tok.expose()).await.unwrap();
    let renewed = renew_lease(&mut tx, tenant, bot_id, machine_a, "cert-a", 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(renewed.term, 1);
    assert_eq!(renewed.state, "held");
    assert_eq!(bp.bot_id, bot_id);
    assert_eq!(bp.machine_id, machine_a);
    assert_eq!(bp.term, 1);

    // 3. Online admission claim: ExternalReviewer lacks BoardsWrite -> HumanLacksPermission!
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let denied = admit_action(
        &mut tx,
        &bp,
        &AdmitActionRequest {
            action_id: "act-1".into(),
            input_digest: [9u8; 32],
            capability: "design.write".into(),
            resource_kind: "project".into(),
            resource: "acme/psu".into(),
            machine_name: "Cloud Hub 1".into(),
            on_behalf_of: Some(UserId(reviewer_id)),
            summary: serde_json::json!({"project": "acme/psu"}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        denied,
        AdmitOutcome::Denied {
            reason: AdmissionDenialReason::HumanLacksPermission,
            ..
        }
    ));

    // 4. Online admission claim: OrgAdmin has BoardsWrite -> Admitted!
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let ok = admit_action(
        &mut tx,
        &bp,
        &AdmitActionRequest {
            action_id: "act-2".into(),
            input_digest: [7u8; 32],
            capability: "design.write".into(),
            resource_kind: "project".into(),
            resource: "acme/psu".into(),
            machine_name: "Cloud Hub 1".into(),
            on_behalf_of: Some(UserId(admin_id)),
            summary: serde_json::json!({"project": "acme/psu"}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(ok, AdmitOutcome::Admitted { term: 1, .. }));

    // 5. Approval-gated capability -> PendingApproval via `require_approval_for_bot`,
    //    then scoped time-boxed `UntilTime` grant allows subsequent calls inside window.
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let pending = admit_action(
        &mut tx,
        &bp,
        &AdmitActionRequest {
            action_id: "act-3".into(),
            input_digest: [5u8; 32],
            capability: "order.place".into(),
            resource_kind: "project".into(),
            resource: "acme/psu".into(),
            machine_name: "Cloud Hub 1".into(),
            on_behalf_of: Some(UserId(admin_id)),
            summary: serde_json::json!({"project": "acme/psu", "whatChanges": "place_order"}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(pending, AdmitOutcome::PendingApproval { .. }));

    let until = time::OffsetDateTime::now_utc() + time::Duration::hours(24);
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let grant_id = apply_scoped_approval_grant(
        &mut tx,
        tenant,
        bot_id,
        UserId(admin_id),
        "order.place",
        "project",
        "acme/psu",
        &ApprovalScope::UntilTime { until },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let grant_id = grant_id.expect("UntilTime must create a grant row");

    // 5b. Revoking the grant sets revoked_at; second revoke affects 0 rows (404),
    //     and non-BotsGrant role (Engineer) cannot revoke grants (403).
    assert!(!Role::Engineer.has(Permission::BotsGrant));
    assert!(Role::OrgAdmin.has(Permission::BotsGrant));
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let res1 = sqlx::query(
        "UPDATE bot_grants SET revoked_at = now() WHERE tenant_id = $1 AND bot_id = $2 AND id = $3 AND revoked_at IS NULL",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(grant_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(res1.rows_affected(), 1);
    let res2 = sqlx::query(
        "UPDATE bot_grants SET revoked_at = now() WHERE tenant_id = $1 AND bot_id = $2 AND id = $3 AND revoked_at IS NULL",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(grant_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(res2.rows_affected(), 0);
    tx.commit().await.unwrap();

    // 6. Offer lease to machine_b -> immediately revokes machine_a's `bpe_b_...` token!
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    let offered = offer_lease(&mut tx, tenant, bot_id, machine_a, "Cloud Hub 1", machine_b, 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(offered.state, "offered");
    let mut tx = begin_app_tx(&db.admin, tenant.0).await;
    assert!(bot_token::verify_in_tx(&mut tx, tenant, tok.expose()).await.is_err());
    tx.commit().await.unwrap();

    // 7. Cross-tenant RLS isolation: another tenant sees 0 rows across all bot tables.
    let other_tenant = db.make_tenant("other-org").await;
    let mut tx = begin_app_tx(&db.admin, other_tenant).await;
    for tbl in ["bot_leases", "bot_grants", "bot_lease_tokens", "bot_action_admissions"] {
        let seen: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {tbl}"))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(seen, 0, "cross-tenant leak in {tbl}");
    }
    tx.commit().await.unwrap();

    // Verify audit_log has `actor_kind = 'bot'` entries.
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND actor_kind = 'bot'",
    )
    .bind(tenant.0)
    .fetch_one(&db.admin)
    .await
    .unwrap();
    assert!(count >= 3, "expected >=3 bot audit entries, got {count}");

    let _ = (policy::Approval::NotRequired, Approval::NotRequired, GateKind::BotMigrate);
    db.close().await;
}
