# Adapter Support Reference

Database adapters isolate backend-specific connection and protocol behavior from the safety policy layer.

## Supported Areas

- PostgreSQL adapter
- MySQL adapter
- MariaDB compatibility

## Design Principle

Policy decisions should remain independent from backend-specific connection details wherever practical.

Adapter changes should include focused connection, protocol, and regression coverage before release.
