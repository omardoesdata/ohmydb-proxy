# Configuration Reference

## Policy Configuration

Policy configuration controls how the proxy responds to operations classified as safe, risky, unsupported, or ambiguous.

## Fail-Safe Configuration

Fail-safe behavior controls how protocol traffic is handled when the proxy cannot safely inspect or interpret it.

## Database Configuration

Database connection settings define the backend endpoint and credentials used by the proxy. Secrets should be supplied through the deployment environment rather than committed to source control.

## Estimation Configuration

Impact estimation may use a dedicated read-only database connection to estimate the number of affected rows before a mutation is executed.

## Operational Principle

Configuration should make safety behavior explicit. Changes to policy, fail-safe handling, estimation, or database connectivity should be validated with focused tests before deployment.
