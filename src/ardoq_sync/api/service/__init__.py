"""Domain service: resource handlers and business rules.

Handlers receive a verified Principal from the gateway layer and decide
authorisation (scopes and resource-level rules); they never parse tokens,
count requests or deal with idempotency, which the middleware owns.
"""
