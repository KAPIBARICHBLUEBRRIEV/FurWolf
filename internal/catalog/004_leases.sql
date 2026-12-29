-- RU: Один профиль представляет один узел. NULL закрепляет копию без срока.
-- EN: Each profile represents one node. NULL pins a copy indefinitely.
CREATE TABLE IF NOT EXISTS leases (
    object_hash TEXT NOT NULL REFERENCES objects(sha256) ON DELETE CASCADE,
    collection TEXT NOT NULL CHECK(length(collection)>0),
    until_s INTEGER,
    verified_s INTEGER NOT NULL,
    PRIMARY KEY(object_hash, collection)
) STRICT;
