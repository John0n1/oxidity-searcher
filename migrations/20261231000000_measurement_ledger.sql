-- Durable observation funnel for later shadow-mode queries.
-- Estimates stay in execution_estimates. Realized P&L stays in settlements.

CREATE TABLE IF NOT EXISTS decoded_swaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_id INTEGER NOT NULL,
    opportunity_id TEXT NOT NULL,
    source TEXT NOT NULL,
    router TEXT NOT NULL,
    router_kind TEXT NOT NULL,
    path TEXT NOT NULL,
    amount_in TEXT NOT NULL,
    min_out TEXT NOT NULL,
    recipient TEXT NOT NULL,
    observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (chain_id, opportunity_id, source)
);

CREATE TABLE IF NOT EXISTS planned_candidates (
    candidate_id TEXT PRIMARY KEY,
    chain_id INTEGER NOT NULL,
    opportunity_id TEXT NOT NULL,
    source TEXT NOT NULL,
    target_token TEXT,
    plan_type TEXT NOT NULL,
    funding_asset TEXT,
    size_wei TEXT NOT NULL,
    funding_headroom_wei TEXT,
    selected BOOLEAN NOT NULL DEFAULT FALSE,
    rejected_reason TEXT,
    planned_tx_hash TEXT,
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN (
            'planned',
            'rejected',
            'build_failed',
            'simulated',
            'simulation_failed'
        )),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS simulation_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_id INTEGER NOT NULL,
    opportunity_id TEXT,
    candidate_id TEXT,
    strategy TEXT,
    planned_tx_hash TEXT,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    fail_index INTEGER,
    fail_to TEXT,
    fail_selector TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_decoded_swaps_opportunity
    ON decoded_swaps(chain_id, opportunity_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_planned_candidates_status
    ON planned_candidates(chain_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_planned_candidates_opportunity
    ON planned_candidates(chain_id, opportunity_id);
CREATE INDEX IF NOT EXISTS idx_simulation_failures_created
    ON simulation_failures(chain_id, created_at);
CREATE INDEX IF NOT EXISTS idx_simulation_failures_reason
    ON simulation_failures(chain_id, reason);
