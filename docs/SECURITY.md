# Security

Security rules for the V0 authorization boundary. The product and wire-format specification lives in [README.md](../README.md).

## Sensitive Data

- Protect the private signing key in `identity.toml` (`0600` on Unix); never put it in tokens or logs.
- Treat all received tokens and local persisted tokens as untrusted until validated.
- Avoid logging unnecessary identity or prompt content.

## Trust Boundaries

- The requester trusts only its protected local key and configured partner public key.
- The partner signs only after verifying the request.
- The V2 web interface is hosted by the CLI; the browser receives request data but never the partner private key.
- Transport, relays, browsers, and adapters are untrusted delivery/integration surfaces; only the partner signature authorizes a grant.

## Review Rules

Changes to signature coverage, token fields, key handling, quota enforcement, or adapter blocking require focused security review and regression tests. Backup, rotation, and secure deletion remain unspecified.

See [ARCHITECTURE.md](../ARCHITECTURE.md) for code boundaries.
