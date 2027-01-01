# Observability Guide

The proxy should provide enough operational information to understand what happened without exposing credentials or unnecessary sensitive values.

## Useful signals

- connection lifecycle
- SQL operation type
- policy decision
- estimated impact
- confirmation outcome
- protocol errors
- backend connection failures

## Investigation flow

`	ext
Observed behavior
      |
      v
Proxy output / error
      |
      v
Identify subsystem
      |
      +--> protocol
      +--> classifier
      +--> policy
      +--> estimator
      +--> backend
      |
      v
Run focused regression test
``r

Operational diagnostics should complement automated tests, not replace them.
