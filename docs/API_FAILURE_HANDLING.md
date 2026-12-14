# API Failure Handling

Backend connection failures, protocol errors, and policy failures should remain distinguishable during troubleshooting.

The proxy should return an appropriate error to the client, preserve connection state where possible, and avoid exposing credentials or unnecessary backend details.

Unexpected failures should be reproducible through focused tests before implementation changes are considered complete.
