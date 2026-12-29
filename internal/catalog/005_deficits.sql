-- RU: Начало непрерывного дефицита для локального профиля и выбранного снимка.
-- EN: Start of a continuous shortfall for this profile and capture.
CREATE TABLE IF NOT EXISTS deficits (
    capture_id TEXT PRIMARY KEY CHECK(length(capture_id)=64),
    target INTEGER NOT NULL CHECK(target>0),
    since_ns INTEGER NOT NULL
) STRICT;
