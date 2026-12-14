# Live Demo Checklist

Before demonstrating the proxy:

1. Confirm the database backend is running.
2. Confirm the proxy is using the intended configuration.
3. Verify a normal SELECT succeeds.
4. Verify a targeted mutation follows the expected policy.
5. Demonstrate a broad mutation being blocked or requiring confirmation.
6. Show the resulting policy message or audit information.
7. Reset the demonstration data before repeating the scenario.

The demonstration should show both normal database functionality and the safety boundary enforced by the proxy.
