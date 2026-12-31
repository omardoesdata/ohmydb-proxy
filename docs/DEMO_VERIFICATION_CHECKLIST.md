# Demo Verification Checklist

Before demonstrating the proxy:

- Confirm the database backend is reachable.
- Confirm the proxy can establish its backend connection.
- Run a harmless SELECT.
- Run a targeted mutation with a WHERE clause.
- Run a broad mutation without a WHERE clause.
- Confirm the unsafe mutation is blocked by policy.
- Confirm the database state was not changed by the blocked operation.
- Review the resulting policy decision and diagnostic output.
