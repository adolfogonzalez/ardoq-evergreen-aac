"""Edge concerns: request IDs, JWT authentication and rate limiting.

In production, Azure API Management enforces these first (validate-jwt and
rate-limit-by-key policies). The service repeats authentication as defence in
depth and runs the limiter for local and test parity. Domain handlers only ever
see a verified Principal; they never parse tokens or count requests.
"""
