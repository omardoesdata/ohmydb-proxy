# Troubleshooting Quick Reference

## Proxy cannot connect to database

Check the database host, port, credentials, and backend availability.

## Safe query is unexpectedly blocked

Check the SQL classification, active policy configuration, and relevant regression tests.

## Unsafe mutation reaches the database

Check that the request is actually routed through the proxy and that the expected policy is enabled.

## Protocol inspection failure

Review the configured fail-safe behavior and protocol regression coverage.

Operational troubleshooting should distinguish connectivity failures from policy decisions.
