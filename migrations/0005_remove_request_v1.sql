-- v0.2 is a clean protocol boundary: request v1 has no signed reason slot and
-- is no longer a decision object the Rust or TypeScript implementation accepts.
DELETE FROM relay_grants
WHERE request_id IN (SELECT request_id FROM relay_requests WHERE version <> 2);

DELETE FROM relay_requests WHERE version <> 2;
