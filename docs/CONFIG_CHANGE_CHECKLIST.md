# Configuration Change Checklist

Before changing policy, fail-safe behavior, estimation, database connectivity, or logging configuration:

- Confirm the intended behavior.
- Check whether existing tests cover the affected path.
- Validate the change in a non-production environment.
- Review security and information-exposure implications.
- Run focused tests.
- Review the final diff before deployment.

Configuration changes should be treated as security-sensitive when they can alter whether database operations are allowed, confirmed, or blocked.
