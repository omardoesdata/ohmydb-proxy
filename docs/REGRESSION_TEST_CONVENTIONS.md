# Regression Test Conventions

Regression tests should reproduce a specific previously observed behavior or protect an explicit safety contract.

Tests should prefer small inputs, explicit assertions, and deterministic outcomes.

Protocol and policy regressions should verify both the decision and important explanatory information when that information is part of the public behavior.

A regression test should fail for the original bug and pass only when the intended behavior is restored.
