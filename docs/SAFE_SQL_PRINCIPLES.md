# Safe SQL Principles

Prefer explicit targets and predicates for mutations.

Treat broad UPDATE and DELETE operations as potentially high impact.

Do not assume a syntactically valid query is automatically safe.

Policy decisions should be explicit, explainable, and covered by regression tests.

When the proxy cannot safely understand an operation, its configured fail-safe behavior must determine the outcome.
