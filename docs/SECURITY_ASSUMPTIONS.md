# Security Assumptions and Non-Goals

## Security Assumptions

The SQL Safety Proxy assumes that:

1. The proxy is placed between the database client and database server.
2. Database traffic intended to be protected is routed through the proxy.
3. The database credentials used by the client are valid for the target
   database.
4. The configured policy represents the organization's intended safety
   requirements.
5. Operations that cannot be safely interpreted may require fail-safe
   handling.

## What the Proxy Protects Against

The primary purpose of the proxy is to reduce the risk of:

- accidental destructive SQL;
- unexpectedly large mutations;
- unsafe operations without required predicates;
- unsupported or ambiguous protocol traffic bypassing policy inspection;
- sensitive values appearing unnecessarily in security/audit output.

## Non-Goals

The SQL Safety Proxy is not intended to:

- replace database authentication;
- replace database authorization;
- replace database backups;
- provide database encryption at rest;
- guarantee that every business-level SQL operation is semantically correct;
- terminate TLS unless explicitly supported by the configured deployment;
- replace database-native auditing.

## Security Boundary

The proxy is a policy enforcement layer:

```text
Client
  |
  v
SQL Safety Proxy
  |
  +--> inspect
  +--> classify
  +--> estimate
  +--> apply policy
  |
  v
Database

The proxy therefore complements, rather than replaces, the database's
native security controls.
