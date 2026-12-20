CREATE VIRTUAL TABLE IF NOT EXISTS capture_text USING fts5(
    object_hash UNINDEXED, body, tokenize='unicode61'
);
CREATE INDEX IF NOT EXISTS captures_time ON captures(captured_at DESC, id);
