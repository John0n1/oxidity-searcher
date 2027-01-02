-- Profit-guard rejects must keep the amounts that failed the guard.
ALTER TABLE planned_candidates ADD COLUMN quoted_profit_wei TEXT;
ALTER TABLE planned_candidates ADD COLUMN gas_cost_wei TEXT;
ALTER TABLE planned_candidates ADD COLUMN execution_cost_wei TEXT;
ALTER TABLE planned_candidates ADD COLUMN shortfall_wei TEXT;
