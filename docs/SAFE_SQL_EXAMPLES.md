# Safe SQL Examples

## Read-only query

`sql
SELECT id, name FROM users WHERE active = true;
``r

## Targeted mutation

`sql
UPDATE users SET active = false WHERE id = 1;
``r

## Unsafe mutation

`sql
UPDATE users SET active = false;
``r

The final mutation intentionally has no WHERE clause and is the type of broad operation the safety policy should identify before execution.
