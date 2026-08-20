-- A denial is consequential state for the requester. Persist the exact partner
-- key and BRRELAY1-DENY signature so clients can verify it locally rather than
-- trusting the relay's status string.
ALTER TABLE relay_requests ADD COLUMN denial_partner TEXT;
ALTER TABLE relay_requests ADD COLUMN denial_signature TEXT;
