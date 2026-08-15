"""
Logging configuration and secret redaction.

Library modules here log through the standard :mod:`logging` module and
never print directly; only the CLI entry point configures handlers. That
keeps Aegis embeddable — an application importing it controls its own log
routing and is not spammed by a library writing to stdout.

Because this tool handles API keys, a redaction filter is installed on the
root Aegis logger. Any secret registered via :func:`register_secret` is
replaced with ``***REDACTED***`` in log output, which matters because
provider error bodies are logged verbatim and can echo back request
material.
"""

from __future__ import annotations

import contextlib
import logging
import sys
from typing import Final

__all__ = [
    "REDACTION_PLACEHOLDER",
    "clear_secrets",
    "configure_logging",
    "force_utf8_streams",
    "get_logger",
    "redact",
    "register_secret",
]

LOGGER_NAMESPACE: Final = "aegis"
REDACTION_PLACEHOLDER: Final = "***REDACTED***"

# Secrets are process-global because they are a property of the run (the
# API key in use), not of any single log call site.
_secrets: set[str] = set()

# Below this length a "secret" is more likely to be a placeholder than a real
# credential, and redacting a 3-character string would mangle ordinary text.
_MIN_REDACTABLE_LENGTH: Final = 8


def force_utf8_streams() -> None:
    """Make stdout/stderr tolerate non-ASCII output.

    Reports, payload text and detection explanations legitimately contain
    non-ASCII (arrows, box drawing, and — unavoidably for this tool —
    homoglyph and zero-width characters from the attack corpus). On a legacy
    Windows console stdout defaults to cp1252, where printing any of that
    raises UnicodeEncodeError and kills the process mid-output. Re-encoding
    as UTF-8 with ``errors="replace"`` degrades an unrenderable glyph to a
    placeholder instead of aborting.

    Every entry point calls this — both the CLI and the GUI, since
    ``aegis-gui`` dispatches straight into the GUI without passing through
    the CLI.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        # A detached or unusual stream cannot be reconfigured; ASCII-only
        # output still works, so this is not worth failing over.
        with contextlib.suppress(ValueError, OSError):
            reconfigure(encoding="utf-8", errors="replace")


def register_secret(value: str | None) -> None:
    """Register a value to be scrubbed from all Aegis log output."""
    if value and len(value) >= _MIN_REDACTABLE_LENGTH:
        _secrets.add(value)


def clear_secrets() -> None:
    """Forget all registered secrets (used by tests)."""
    _secrets.clear()


def redact(text: str) -> str:
    """Replace every registered secret occurring in ``text``."""
    for secret in _secrets:
        if secret in text:
            text = text.replace(secret, REDACTION_PLACEHOLDER)
    return text


class SecretRedactingFilter(logging.Filter):
    """Scrubs registered secrets from a record's message and arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not _secrets:
            return True
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: redact(v) if isinstance(v, str) else v for k, v in record.args.items()}
            else:
                record.args = tuple(redact(a) if isinstance(a, str) else a for a in record.args)
        return True


def get_logger(name: str) -> logging.Logger:
    """Return the Aegis-namespaced logger for a module.

    Call as ``get_logger(__name__)``; module names already start with
    ``aegis.`` so they nest under the namespace root automatically.
    """
    return logging.getLogger(name if name.startswith(LOGGER_NAMESPACE) else f"{LOGGER_NAMESPACE}.{name}")


def configure_logging(
    verbosity: int = 0,
    *,
    quiet: bool = False,
    log_file: str | None = None,
) -> logging.Logger:
    """Configure handlers on the Aegis logger namespace.

    Only entry points (the CLI, the GUI) should call this.

    ``verbosity`` maps ``0 → INFO``, ``1 → DEBUG``, ``2+ → DEBUG`` with
    timestamps and module names. ``quiet`` overrides it to ``WARNING``.
    Diagnostics go to stderr so that machine-readable report output on
    stdout stays clean and pipeable.
    """
    root = logging.getLogger(LOGGER_NAMESPACE)

    # Idempotent: re-configuring (e.g. GUI launched from the CLI) must not
    # stack duplicate handlers and double every line.
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()

    if quiet:
        level = logging.WARNING
    elif verbosity >= 1:
        level = logging.DEBUG
    else:
        level = logging.INFO

    detailed = verbosity >= 2
    fmt = "%(asctime)s %(levelname)-8s %(name)s: %(message)s" if detailed else "%(message)s"

    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(logging.Formatter(fmt, datefmt="%H:%M:%S"))
    stream.addFilter(SecretRedactingFilter())
    root.addHandler(stream)

    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s"))
        file_handler.addFilter(SecretRedactingFilter())
        root.addHandler(file_handler)

    root.setLevel(level)
    # Don't hand records to the root logger as well; that would duplicate
    # output for any application that configured its own root handler.
    root.propagate = False
    return root
