# Architecture Quick Reference

The SQL Safety Proxy sits between the database client and the target database.

`	ext
Client
  |
  v
SQL Safety Proxy
  |
  +--> protocol handling
  +--> SQL classification
  +--> policy evaluation
  +--> impact estimation
  +--> confirmation / blocking
  |
  v
Database
``r

The proxy is a safety enforcement layer and does not replace database authentication, authorization, backups, or native security controls.
