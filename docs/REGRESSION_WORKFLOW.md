# Regression Workflow

When fixing or hardening behavior:

1. Reproduce the behavior with a focused test.
2. Make the smallest appropriate change.
3. Run the focused regression test.
4. Run related tests.
5. Review the final diff before merging.

Regression tests should protect observable safety behavior rather than implementation details.
