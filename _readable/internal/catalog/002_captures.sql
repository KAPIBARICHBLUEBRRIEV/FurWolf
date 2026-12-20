CREATE TABLE IF NOT EXISTS captures (
    id TEXT PRIMARY KEY CHECK(length(id)=64 AND id NOT GLOB '*[^0-9a-f]*'),
    source TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    object_hash TEXT NOT NULL REFERENCES objects(sha256),
    size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 9007199254740991),
    collection TEXT NOT NULL,
    observer_key TEXT NOT NULL,
    rights TEXT NOT NULL,
    schema_version INTEGER NOT NULL CHECK(schema_version = 1)
) STRICT;
CREATE INDEX IF NOT EXISTS captures_history ON captures(source, captured_at DESC, id);
CREATE INDEX IF NOT EXISTS captures_object ON captures(object_hash);
