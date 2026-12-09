"""This file contains custom Exception classes for Cyware Intel Exchange connector."""


class CywareIntelExchangeException(Exception):
    """Exception class to handle general Cyware Intel Exchange connector exceptions."""

    def __init__(self, message=None) -> None:
        """Initialize custom Cyware Intel Exchange exception with custom message."""
        super().__init__(message)


class CywareIntelExchangeTimeoutException(Exception):
    """Exception class to handle the function approaching its execution time limit."""

    def __init__(self, message=None) -> None:
        """Initialize custom Cyware Intel Exchange timeout exception with custom message."""
        super().__init__(message)


class CywareIntelExchangeAuthenticationException(Exception):
    """Exception class to handle Cyware Intel Exchange authentication (HMAC signature) failures."""

    def __init__(self, message=None) -> None:
        """Initialize custom Cyware Intel Exchange authentication exception with custom message."""
        super().__init__(message)


class CywareIntelExchangeAPIException(Exception):
    """Exception class to handle Cyware Intel Exchange API call failures."""

    def __init__(self, message=None) -> None:
        """Initialize custom Cyware Intel Exchange API exception with custom message."""
        super().__init__(message)


class SentinelAuthenticationException(Exception):
    """Exception class to handle Microsoft Entra ID token generation failures."""

    def __init__(self, message=None) -> None:
        """Initialize custom Sentinel authentication exception with custom message."""
        super().__init__(message)


class SentinelUploadException(Exception):
    """Exception class to handle Microsoft Sentinel Upload Indicator API failures."""

    def __init__(self, message=None) -> None:
        """Initialize custom Sentinel upload exception with custom message."""
        super().__init__(message)
