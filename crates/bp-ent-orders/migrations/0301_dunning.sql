-- Plans, dunning and entitlement.
--
-- `plan`             which self-serve plan the subscription is for.
-- `billing_exempt`   set by the operator only (invoiced / comped tenants):
--                    always entitled, never read-only.
-- `payment_failed_at` first failed payment of the current dunning episode.
-- `grace_until`      end of the grace window. While set the tenant is read
--                    only and Boat VMs are paused; after it passes the tenant
--                    stays read only (data is never deleted) until it pays.
-- `dunning_event_at` the Stripe `created` time of the last event that moved
--                    the dunning state, so an older event delivered late
--                    cannot undo a newer one.
ALTER TABLE billing_accounts
  ADD COLUMN plan               text CHECK (plan IN ('cloud_home_monthly', 'cloud_home_annual', 'enterprise')),
  ADD COLUMN billing_exempt     boolean NOT NULL DEFAULT false,
  ADD COLUMN payment_failed_at  timestamptz,
  ADD COLUMN grace_until        timestamptz,
  ADD COLUMN dunning_event_at   timestamptz;

-- A tenant cannot exempt itself or shorten / skip its own dunning: bp_app may
-- insert and update the row (webhook, customer creation) but never set
-- `billing_exempt`, and only the webhook path updates the dunning columns.
REVOKE INSERT, UPDATE ON billing_accounts FROM bp_app;
GRANT INSERT (tenant_id, stripe_customer_id, stripe_subscription_id, subscription_status, seats,
              current_period_end, updated_at, plan)
  ON billing_accounts TO bp_app;
GRANT UPDATE (stripe_customer_id, stripe_subscription_id, subscription_status, seats,
              current_period_end, updated_at, plan, payment_failed_at, grace_until,
              dunning_event_at)
  ON billing_accounts TO bp_app;

-- Rollout for tenants that exist before paid self-serve launches:
-- - on a live Stripe subscription (active / trialing): normal billing, no
--   exemption, so dunning applies to them from now on;
-- - already overdue (past_due / unpaid): normal billing, and they get the
--   full grace window from today rather than being read only at deploy;
-- - everyone else (pilots, invoiced customers, no or ended subscription):
--   grandfathered as exempt. The operator clears the flag once such a
--   tenant moves to a Stripe plan.
-- New tenants start with no row: not exempt.
UPDATE billing_accounts SET grace_until = now() + interval '14 days', payment_failed_at = now()
  WHERE subscription_status IN ('past_due', 'unpaid') AND grace_until IS NULL;
INSERT INTO billing_accounts (tenant_id, billing_exempt)
  SELECT id, true FROM tenants
  ON CONFLICT (tenant_id) DO UPDATE SET billing_exempt = true
  WHERE billing_accounts.subscription_status NOT IN ('active', 'trialing', 'past_due', 'unpaid');
