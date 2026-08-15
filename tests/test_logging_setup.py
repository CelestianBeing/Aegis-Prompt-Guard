import logging

import pytest

from aegis.logging_setup import (
    LOGGER_NAMESPACE,
    REDACTION_PLACEHOLDER,
    SecretRedactingFilter,
    clear_secrets,
    configure_logging,
    get_logger,
    redact,
    register_secret,
)

_SECRET = "sk-ant-super-secret-key-123456"


@pytest.fixture(autouse=True)
def _clean_logging_state():
    """Secrets and handlers are process-global; reset around every test so
    nothing leaks into the rest of the suite."""
    clear_secrets()
    root = logging.getLogger(LOGGER_NAMESPACE)
    original = list(root.handlers)
    root.handlers.clear()

    yield

    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    root.handlers.extend(original)
    clear_secrets()


# ── redaction ────────────────────────────────────────────────────────────────


def test_registered_secret_is_redacted():
    register_secret(_SECRET)
    assert redact(f"key={_SECRET} rest") == f"key={REDACTION_PLACEHOLDER} rest"


def test_multiple_secrets_are_all_redacted():
    register_secret(_SECRET)
    register_secret("another-long-secret")
    scrubbed = redact(f"{_SECRET} and another-long-secret")
    assert _SECRET not in scrubbed
    assert "another-long-secret" not in scrubbed


def test_short_values_are_not_registered():
    """Redacting a 3-character 'secret' would mangle ordinary prose."""
    register_secret("abc")
    assert redact("abc def") == "abc def"


def test_none_and_empty_values_are_ignored():
    register_secret(None)
    register_secret("")
    assert redact("unchanged text") == "unchanged text"


def test_clear_secrets_stops_redaction():
    register_secret(_SECRET)
    clear_secrets()
    assert redact(_SECRET) == _SECRET


def test_redact_is_a_noop_when_secret_absent():
    register_secret(_SECRET)
    assert redact("nothing sensitive here") == "nothing sensitive here"


# ── filter ───────────────────────────────────────────────────────────────────


def _record(msg, args=None):
    return logging.LogRecord(
        name="aegis.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=args,
        exc_info=None,
    )


def test_filter_scrubs_the_message():
    register_secret(_SECRET)
    record = _record(f"using {_SECRET}")
    assert SecretRedactingFilter().filter(record) is True
    assert _SECRET not in record.msg


def test_filter_scrubs_tuple_args():
    register_secret(_SECRET)
    record = _record("using %s", (_SECRET,))
    SecretRedactingFilter().filter(record)
    assert record.args == (REDACTION_PLACEHOLDER,)


def test_filter_scrubs_dict_args():
    register_secret(_SECRET)
    # logging passes the mapping form as a 1-tuple wrapping the dict, which
    # LogRecord then unwraps into record.args.
    record = _record("using %(k)s", ({"k": _SECRET},))
    SecretRedactingFilter().filter(record)
    assert record.args == {"k": REDACTION_PLACEHOLDER}


def test_filter_leaves_non_string_args_alone():
    register_secret(_SECRET)
    record = _record("count %d", (42,))
    SecretRedactingFilter().filter(record)
    assert record.args == (42,)


# ── configure_logging ────────────────────────────────────────────────────────


def test_secret_never_reaches_the_stream(capsys):
    configure_logging()
    register_secret(_SECRET)
    get_logger("aegis.test").info("calling with key %s", _SECRET)

    captured = capsys.readouterr()
    assert _SECRET not in captured.err
    assert REDACTION_PLACEHOLDER in captured.err
    assert "calling with key" in captured.err


def test_diagnostics_go_to_stderr_not_stdout(capsys):
    """The CLI writes machine-readable results to stdout; logs must not
    contaminate it (`aegis analyze --json | jq` has to keep working)."""
    configure_logging()
    get_logger("aegis.test").warning("a diagnostic")

    captured = capsys.readouterr()
    assert "a diagnostic" in captured.err
    assert captured.out == ""


def test_configure_logging_is_idempotent():
    configure_logging()
    first = len(logging.getLogger(LOGGER_NAMESPACE).handlers)
    configure_logging()
    assert len(logging.getLogger(LOGGER_NAMESPACE).handlers) == first


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"verbosity": 0}, logging.INFO),
        ({"verbosity": 1}, logging.DEBUG),
        ({"verbosity": 2}, logging.DEBUG),
        ({"quiet": True}, logging.WARNING),
        ({"verbosity": 3, "quiet": True}, logging.WARNING),
    ],
)
def test_verbosity_maps_to_level(kwargs, expected):
    verbosity = kwargs.pop("verbosity", 0)
    assert configure_logging(verbosity, **kwargs).level == expected


def test_log_file_receives_redacted_output(tmp_path):
    log_path = tmp_path / "aegis.log"
    configure_logging(log_file=str(log_path))
    register_secret(_SECRET)
    get_logger("aegis.test").info("key is %s", _SECRET)

    # Detach the file handler before reading, so the write is flushed and the
    # handle is closed (pytest is configured to turn ResourceWarning into an
    # error, and Windows will not let us delete an open file).
    configure_logging()

    contents = log_path.read_text(encoding="utf-8")
    assert _SECRET not in contents
    assert REDACTION_PLACEHOLDER in contents


def test_get_logger_namespaces_under_aegis():
    assert get_logger("aegis.core.engine").name == "aegis.core.engine"
    assert get_logger("mymodule").name == f"{LOGGER_NAMESPACE}.mymodule"


def test_logger_does_not_propagate_to_root():
    """Prevents double output for an app that configured its own root logger."""
    assert configure_logging().propagate is False
