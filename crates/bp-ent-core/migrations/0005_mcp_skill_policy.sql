-- Org-wide MCP server and custom skill governance policy.
ALTER TABLE tenant_settings
  ADD COLUMN mcp_skill_policy jsonb NOT NULL DEFAULT '{}'::jsonb;
