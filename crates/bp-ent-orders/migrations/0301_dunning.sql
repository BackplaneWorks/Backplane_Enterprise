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

-- A tenant cannot exempt itself: bp_app may update the row (webhook, customer
-- creation) but never this column.
REVOKE UPDATE ON billing_accounts FROM bp_app;
GRANT UPDATE (stripe_customer_id, stripe_subscription_id, subscription_status, seats,
              current_period_end, updated_at, plan, payment_failed_at, grace_until,
              dunning_event_at)
  ON billing_accounts TO bp_app;

-- Every tenant that exists before paid self-serve launches is grandfathered
-- (pilot and invoiced customers). New tenants start un-exempt. The operator
-- clears the flag once a grandfathered tenant moves to a Stripe plan.
INSERT INTO billing_accounts (tenant_id, billing_exempt)
  SELECT id, true FROM tenants
  ON CONFLICT (tenant_id) DO UPDATE SET billing_exempt = true;
