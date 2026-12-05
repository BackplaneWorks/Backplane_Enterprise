//! Backplane Enterprise team workspace (`bp-ent-workspace`).
//!
//! Three things a team needs around the agent + hardware workspace:
//!
//! - [`settings`]: backup, restore and multi-device sync of a person's
//!   Backplane settings, plus an org baseline admins publish (with keys the
//!   org locks). Documents are versioned and stored envelope-encrypted.
//! - [`vault`]: the secrets vault. Org secrets are shared by role, personal
//!   secrets are private to their owner; values are write-only except through
//!   an audited, rate-limited reveal.
//! - [`vm_secrets`]: credential handoff. A person grants their remote hub (remote
//!   hub) vault secrets; the remote hub fetches them over its mTLS identity.
//! - [`bots`]: shared org bots, checked against the org LLM policy and the
//!   `enable_external_mcp` approval gate.
//! - [`mcp`]: org-wide and personal MCP server registry, governed by
//!   `McpSkillPolicy` and the `enable_external_mcp` approval gate.
//! - [`skills`]: org-wide and personal custom skills registry (inline markdown
//!   with extra files or Git repository), governed by `McpSkillPolicy` and the
//!   `approve_skill_scripts` approval gate.
//! - [`hub_sync`]: OSS-compatible hub configuration sync (`GET /v1/hub/config`
//!   and mTLS `POST /v1/relay/vm/config`).

#![forbid(unsafe_code)]

pub mod bot_runtime;
pub mod bot_token;
pub mod bots;
mod common;
pub mod hub_sync;
pub mod mcp;
pub mod settings;
pub mod skills;
pub mod vault;
pub mod vm_pairing;
pub mod vm_secrets;

use axum::Router;
use bp_ent_core::AppCtx;
use sqlx::migrate::Migrator;

pub fn migrator() -> Migrator {
    sqlx::migrate!("./migrations")
}

/// All workspace routes, behind authentication.
pub fn router(ctx: AppCtx) -> Router {
    let reveal_rate = bp_ent_core::config::env_parse("BP_VAULT_REVEAL_RATE_PER_MINUTE", 60).unwrap_or(60);
    router_with_limits(ctx, reveal_rate)
}

pub fn router_with_limits(ctx: AppCtx, reveal_rate_per_min: u32) -> Router {
    let routes = Router::new()
        .merge(settings::router(ctx.clone()))
        .merge(vault::router(ctx.clone(), reveal_rate_per_min))
        .merge(bots::router(ctx.clone()))
        .merge(bot_runtime::router(ctx.clone()))
        .merge(mcp::router(ctx.clone()))
        .merge(skills::router(ctx.clone()))
        .merge(hub_sync::router(ctx.clone()))
        .merge(vm_secrets::router(ctx.clone()))
        .merge(vm_pairing::router(ctx.clone()));
    bp_ent_core::http::with_auth(routes, &ctx)
}
