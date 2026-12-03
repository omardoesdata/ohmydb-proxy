# Security Change Review

Use this checklist when a change modifies SQL inspection, policy, protocol handling, database execution, or security logging.

## Inspection
- [ ] The change cannot silently bypass SQL inspection.
- [ ] Unsupported input has explicit handling.
- [ ] Multi-statement behavior is considered.
- [ ] Prepared-statement behavior is considered.

## Policy
- [ ] ALLOW, CONFIRM, and BLOCK behavior is intentional.
- [ ] High-impact operations cannot bypass policy.
- [ ] Estimation failures have explicit behavior.

## Protocol
- [ ] Client/backend synchronization is preserved.
- [ ] Transaction state is preserved.
- [ ] Connection recovery behavior is considered.

## Information Safety
- [ ] Errors do not expose secrets or bound values.
- [ ] Audit/log output is appropriately sanitized.

## Testing
- [ ] A focused regression test was added or updated.
- [ ] Existing focused tests pass.
- [ ] Full regression suite passes.
- [ ] git diff --check passes.

## Reviewer Notes
Document any intentionally unsupported or deferred behavior.
