# Demo Runbook

## Demonstration Flow

1. Start the proxy and database backend.
2. Verify backend connectivity.
3. Execute a safe SELECT query.
4. Execute a targeted UPDATE with a WHERE clause.
5. Demonstrate an unsafe mutation without a WHERE clause.
6. Show that the proxy blocks the unsafe operation before database execution.
7. Review the resulting policy decision and estimated impact.

## Key Message

The proxy does not merely connect to the database. It places a policy enforcement layer between the application and database so potentially destructive SQL can be identified and stopped before execution.
