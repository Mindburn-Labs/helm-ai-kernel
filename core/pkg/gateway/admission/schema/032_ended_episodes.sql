-- Episodes whose session is over. The Control Plane writes one when it tears the
-- session down. A token of that episode then admits and dispatches nothing,
-- though the token itself is valid for some minutes more. No row is ever changed.
CREATE TABLE IF NOT EXISTS authority_ended_episodes (
    tenant_id    TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    episode_id   TEXT NOT NULL CHECK (episode_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    ended_by     TEXT NOT NULL,
    ended_at     TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workspace_id, episode_id)
);
