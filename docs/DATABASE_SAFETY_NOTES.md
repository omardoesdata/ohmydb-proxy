# Database Safety Notes

Database connectivity and SQL safety are separate concerns.

A successful backend connection does not mean a mutation is safe to execute.

Policy evaluation, affected-row estimation, confirmation requirements, and execution should remain independently testable.
