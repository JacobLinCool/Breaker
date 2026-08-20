CREATE TABLE push_subscriptions (
  endpoint_hash TEXT PRIMARY KEY,
  partner TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  expiration_time INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX idx_push_subscriptions_partner
  ON push_subscriptions(partner, created_at DESC);
