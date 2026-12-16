class ProxyVeilError(Exception):
    """Base exception for ProxyVeil operations."""


class ConfigurationError(ProxyVeilError):
    """Raised when configuration is invalid."""


class HTTPRequestError(ProxyVeilError):
    """Raised when an HTTP request cannot be completed safely."""
