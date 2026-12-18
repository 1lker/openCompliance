-- A control's own tests are read from the targets' latest runs by rule, for every control on Home,
-- the framework list and the control register.
CREATE INDEX live_connector_heads_rule ON live_connector_heads (workspace_id, rule_id);
