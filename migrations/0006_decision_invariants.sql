-- Decisions are mutually exclusive. Older relay builds wrote a grant row and
-- request status separately, so an interrupted or racing decision could leave
-- unverifiable mixed state. Preserve only proof that agrees with final status.
DELETE FROM relay_grants
WHERE request_id IN (
  SELECT request_id FROM relay_requests WHERE status <> 'granted'
);

UPDATE relay_requests
SET status = CASE WHEN expires_at <= unixepoch() THEN 'expired' ELSE 'pending' END,
    updated_at = unixepoch()
WHERE status = 'granted'
  AND NOT EXISTS (
    SELECT 1 FROM relay_grants
    WHERE relay_grants.request_id = relay_requests.request_id
  );

UPDATE relay_requests
SET status = CASE WHEN expires_at <= unixepoch() THEN 'expired' ELSE 'pending' END,
    denial_partner = NULL,
    denial_signature = NULL,
    updated_at = unixepoch()
WHERE status = 'denied'
  AND (denial_partner IS NULL OR denial_signature IS NULL);

UPDATE relay_requests
SET denial_partner = NULL,
    denial_signature = NULL
WHERE status <> 'denied';
