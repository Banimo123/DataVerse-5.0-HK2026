CREATE TABLE IF NOT EXISTS hk_archive (
    batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
    body bytea,
    manifest jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS events_dst_ip ON events(dst_ip_pseudo);
CREATE INDEX IF NOT EXISTS events_leaf_hash ON events(leaf_hash);
