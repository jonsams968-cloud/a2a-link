CREATE TABLE IF NOT EXISTS a2a_fences (
    resource_org_id TEXT PRIMARY KEY,
    fencing_token BIGINT NOT NULL CHECK (fencing_token >= 1)
);

CREATE TABLE IF NOT EXISTS a2a_effects (
    resource_org_id TEXT NOT NULL,
    effect_idempotency_key TEXT NOT NULL,
    task_id TEXT NOT NULL,
    effect_id TEXT NOT NULL,
    state TEXT NOT NULL,
    dispatch_state TEXT NOT NULL,
    fencing_token BIGINT NOT NULL,
    external_reference TEXT,
    attempt BIGINT NOT NULL CHECK (attempt >= 1),
    compensation_of_effect_id TEXT,
    committed_at TEXT,
    payload BYTEA NOT NULL,
    PRIMARY KEY (resource_org_id, effect_idempotency_key),
    UNIQUE (resource_org_id, effect_id),
    CONSTRAINT valid_effect_state CHECK (state IN (
        'prepared', 'commit_intent', 'commit_unknown', 'not_committed', 'committed',
        'compensating', 'compensated', 'compensation_failed', 'manual_required', 'cancelled'
    ))
);

CREATE TABLE IF NOT EXISTS a2a_consumed_approvals (
    approval_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS a2a_consumed_grants (
    capability_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS a2a_effects_original_idx
    ON a2a_effects (resource_org_id, compensation_of_effect_id);
