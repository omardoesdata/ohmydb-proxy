# Demo Preflight

Before demonstrating the SQL Safety Proxy:

- Confirm the database backend is running.
- Confirm the configured database port is reachable.
- Confirm the proxy starts without errors.
- Verify a harmless SELECT succeeds.
- Verify a targeted mutation is handled normally.
- Verify a broad mutation is intercepted by policy.
- Confirm the database state remains unchanged after a blocked mutation.
- Keep the relevant logs available for explanation.

## Interview demonstration

The strongest demonstration shows both sides: a legitimate operation continuing normally and a potentially destructive operation being stopped before it reaches the database.
