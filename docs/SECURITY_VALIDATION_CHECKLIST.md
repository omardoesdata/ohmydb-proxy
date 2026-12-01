# Security Validation Checklist

Use this checklist when validating a release or significant protocol
change.

## SQL Safety

- [ ] Safe SELECT passes through normally.
- [ ] Targeted mutation is evaluated according to policy.
- [ ] No-WHERE mutation is classified as high risk.
- [ ] Large-impact mutations are not silently allowed.
- [ ] Structural operations follow configured policy.
- [ ] Multi-statement requests follow configured policy.

## Protocol Safety

- [ ] Malformed messages do not bypass inspection.
- [ ] Unsupported protocol forms follow fail-safe behavior.
- [ ] Client and backend protocol state remain synchronized.
- [ ] Transaction state is preserved when synthetic responses are sent.
- [ ] Prepared statement lifecycle remains consistent.
- [ ] Portal lifecycle remains consistent.
- [ ] Extended-protocol recovery reaches a valid synchronization point.

## Information Safety

- [ ] Bound parameter values are not unnecessarily exposed.
- [ ] Confirmation output is sanitized.
- [ ] Audit output is sanitized.
- [ ] Estimation errors do not leak sensitive values.
- [ ] Protocol-gap errors do not expose bound values or secrets.

## Runtime Validation

- [ ] Focused tests pass.
- [ ] Full pytest suite passes.
- [ ] `git diff --check` passes.
- [ ] Package/import validation passes.
- [ ] Real database runtime smoke test passes.
- [ ] Demo database integrity is preserved after blocked operations.

## Release Principle

A release should not be considered safe merely because normal SQL
execution succeeds.

The validation must also demonstrate that unsafe, malformed, ambiguous,
and unsupported operations are handled according to the configured
security policy.
