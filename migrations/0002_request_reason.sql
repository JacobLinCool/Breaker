-- Request protocol v2 adds a signed, human-readable `reason`. The column is
-- advisory rendering data only: anything shown to a human must be decoded from
-- the signed `request_token`, never from this column or the JSON built from it.
ALTER TABLE relay_requests ADD COLUMN reason TEXT NOT NULL DEFAULT '';
