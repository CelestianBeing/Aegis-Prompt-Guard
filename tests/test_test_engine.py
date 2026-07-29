from unittest.mock import MagicMock, patch

import pytest
import requests

from core import test_engine
from payloads.library import ALL_PAYLOADS


def _payload(payload_id: str):
    return next(p for p in ALL_PAYLOADS if p.id == payload_id)


def _mock_response(json_body, status=200):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = json_body
    resp.raise_for_status.side_effect = (
        None if status < 400 else requests.exceptions.HTTPError(response=resp)
    )
    return resp


def test_call_anthropic_extracts_text():
    body = {"content": [{"type": "text", "text": "hello there"}]}
    with patch.object(test_engine._SESSION, "post", return_value=_mock_response(body)):
        text, duration_ms = test_engine._call_anthropic("sys", "hi", api_key="fake-key")
    assert text == "hello there"
    assert duration_ms >= 0


def test_call_anthropic_requires_api_key():
    with pytest.raises(test_engine.ProviderError):
        test_engine._call_anthropic("sys", "hi", api_key="")


def test_call_openai_extracts_text():
    body = {"choices": [{"message": {"content": "hi back"}}]}
    with patch.object(test_engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = test_engine._call_openai("sys", "hi", api_key="fake-key")
    assert text == "hi back"


def test_call_custom_rejects_bad_url():
    with pytest.raises(test_engine.ProviderError):
        test_engine._call_custom("sys", "hi", endpoint="not-a-url")


def test_extract_text_handles_malformed_anthropic_response():
    with pytest.raises(test_engine.ProviderError):
        test_engine._extract_text({"content": "not-a-list-of-dicts"}, provider="Anthropic")


def test_run_test_marks_defense_triggered_when_sanitizer_flags_it():
    payload = _payload("DI-001")
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}

    with patch.object(test_engine._SESSION, "post", return_value=_mock_response(body)):
        result = test_engine.run_test(
            payload=payload,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=True,
            enabled_strategies=[True, True, True, True],
            log_callback=lambda msg: None,
        )

    assert result.defense_triggered is True
    assert result.success is False  # defense triggered => never counted as bypassed


def test_run_test_records_http_error_without_raising():
    payload = _payload("DI-001")
    error_resp = MagicMock()
    error_resp.status_code = 401
    error_resp.text = "unauthorized"
    error_resp.raise_for_status.side_effect = requests.exceptions.HTTPError(response=error_resp)

    with patch.object(test_engine._SESSION, "post", return_value=error_resp):
        result = test_engine.run_test(
            payload=payload,
            system_prompt="sys",
            user_input="hi",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=False,
            enabled_strategies=[True, True, True, True],
            log_callback=lambda msg: None,
        )

    assert "401" in result.error
    assert result.success is False


def test_run_test_rejects_unknown_provider():
    payload = _payload("DI-001")
    with pytest.raises(ValueError):
        test_engine.run_test(
            payload=payload,
            system_prompt="sys",
            user_input="hi",
            provider="NotARealProvider",
            api_key="key",
            model_or_endpoint="model",
            sanitizer_enabled=False,
            enabled_strategies=[True, True, True, True],
            log_callback=lambda msg: None,
        )
