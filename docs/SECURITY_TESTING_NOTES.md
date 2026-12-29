# Security Testing Notes

Security regression tests should verify that unsafe SQL is rejected before execution.

Tests should cover destructive mutations, missing predicates, protocol inspection failures, and fail-safe decisions.

The test suite should prefer deterministic fixtures and explicit policy assertions.
