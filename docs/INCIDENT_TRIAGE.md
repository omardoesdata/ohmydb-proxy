# Incident Triage

When an operation behaves unexpectedly, first determine which layer produced the result.

## Triage order

1. Check client request and SQL text.
2. Check protocol handling.
3. Check SQL classification.
4. Check policy evaluation.
5. Check affected-row estimation.
6. Check backend connectivity.
7. Check database state.

## Safety rule

Do not treat a database connection failure, protocol failure, and policy rejection as the same problem. Identify the failing layer before changing configuration or code.

Focused regression tests should be added when an incident exposes a previously uncovered behavior.
