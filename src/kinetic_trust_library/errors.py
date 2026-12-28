"""Kinetic Trust Protocol errors."""


__all__ = ("KTPError", "ValidationError", "ConfigurationError", "ProofFormatError")


class KTPError(Exception):
    """Base exception for Kinetic Trust Protocol failures."""


class ValidationError(KTPError):
    """Raised when an input value is invalid."""


class ConfigurationError(KTPError):
    """Raised when a library configuration is invalid."""


class ProofFormatError(KTPError):
    """Raised when compact proof framing or encoding is malformed."""
