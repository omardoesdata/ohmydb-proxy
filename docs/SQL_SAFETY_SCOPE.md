# SQL Safety Scope

The proxy focuses on preventing unsafe database operations before they reach the backend.

Core safety concerns include destructive mutations, missing predicates, excessive row impact, unsupported operations, and protocol paths that cannot be safely inspected.

The proxy complements database-native authentication, authorization, backups, and auditing rather than replacing them.
