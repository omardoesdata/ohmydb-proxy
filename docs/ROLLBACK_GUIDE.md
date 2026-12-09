# Rollback Guide

If a deployment introduces unsafe behavior, first contain affected traffic and preserve sanitized diagnostics.

Rollback should restore the last known-good proxy version and policy configuration, followed by a focused smoke test and database connectivity check.

A rollback should not modify production database data unless a separate, explicitly reviewed recovery procedure requires it.
