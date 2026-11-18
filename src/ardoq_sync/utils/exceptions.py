class IntegrationError(Exception):
    """Base class for all integration exceptions."""


class SecurityError(IntegrationError):
    """Base class for security-related exceptions."""


class ValidationError(SecurityError):
    """Input or response validation failed."""


class AuthenticationError(SecurityError):
    """Authentication or authorisation failed."""


class ConfigurationError(IntegrationError):
    """Missing or invalid configuration."""


class APIError(IntegrationError):
    """External API interaction failed."""


class StatementRefusedError(APIError):
    """The SQL warehouse was reached and the statement ended FAILED: sending it
    again unchanged fails again, while its parts may each succeed."""
