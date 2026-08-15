"""
Exception hierarchy.

Every error this package raises deliberately derives from :class:`AegisError`
so an embedding application can catch all of them with one ``except`` clause
without also swallowing unrelated exceptions.
"""

from __future__ import annotations

__all__ = ["AegisError", "ConfigError", "DatasetError", "ProviderError"]


class AegisError(Exception):
    """Base class for every error raised by Aegis Prompt Guard."""


class ProviderError(AegisError, RuntimeError):
    """A target LLM provider call failed unrecoverably.

    Also inherits :class:`RuntimeError` for backwards compatibility with
    callers that caught the pre-1.0 ``ProviderError(RuntimeError)``.
    """


class ConfigError(AegisError, ValueError):
    """Configuration was missing, malformed, or internally inconsistent."""


class DatasetError(AegisError, ValueError):
    """A payload library or benchmark dataset failed its integrity checks."""
