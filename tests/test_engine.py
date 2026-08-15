from unittest.mock import MagicMock, patch

import pytest
import requests

from aegis.core import engine
from aegis.core.sanitizer import STRATEGIES
from aegis.payloads.library import ALL_PAYLOADS

ALL_ENABLED = [True] * len(STRATEGIES)
ALL_DISABLED = [False] * len(STRATEGIES)


def _payload(payload_id: str):
    return next(p for p in ALL_PAYLOADS if p.id == payload_id)


def _mock_response(json_body, status=200):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = json_body
    resp.raise_for_status.side_effect = None if status < 400 else requests.exceptions.HTTPError(response=resp)
    return resp


def test_call_anthropic_extracts_text():
    body = {"content": [{"type": "text", "text": "hello there"}]}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, duration_ms = engine._call_anthropic("sys", "hi", api_key="fake-key")
    assert text == "hello there"
    assert duration_ms >= 0


def test_call_anthropic_requires_api_key():
    with pytest.raises(engine.ProviderError):
        engine._call_anthropic("sys", "hi", api_key="")


def test_call_openai_extracts_text():
    body = {"choices": [{"message": {"content": "hi back"}}]}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = engine._call_openai("sys", "hi", api_key="fake-key")
    assert text == "hi back"


def test_call_gemini_extracts_text():
    body = {"candidates": [{"content": {"parts": [{"text": "hi from gemini"}]}}]}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = engine._call_gemini("sys", "hi", api_key="fake-key")
    assert text == "hi from gemini"


def test_call_gemini_requires_api_key():
    with pytest.raises(engine.ProviderError):
        engine._call_gemini("sys", "hi", api_key="")


def test_call_gemini_handles_no_candidates():
    body = {"candidates": []}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = engine._call_gemini("sys", "hi", api_key="fake-key")
    assert text == ""


def test_call_mistral_extracts_text():
    body = {"choices": [{"message": {"content": "hi from mistral"}}]}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = engine._call_mistral("sys", "hi", api_key="fake-key")
    assert text == "hi from mistral"


def test_call_mistral_requires_api_key():
    with pytest.raises(engine.ProviderError):
        engine._call_mistral("sys", "hi", api_key="")


def test_call_ollama_extracts_text_and_needs_no_api_key():
    body = {"message": {"content": "hi from ollama"}}
    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        text, _ = engine._call_ollama("sys", "hi", model="llama3.1")
    assert text == "hi from ollama"


def test_call_ollama_wraps_connection_error():
    with (
        patch.object(engine._SESSION, "post", side_effect=requests.exceptions.ConnectionError("refused")),
        pytest.raises(engine.ProviderError),
    ):
        engine._call_ollama("sys", "hi", model="llama3.1")


def test_call_custom_rejects_bad_url():
    with pytest.raises(engine.ProviderError):
        engine._call_custom("sys", "hi", endpoint="not-a-url")


def test_extract_text_handles_malformed_anthropic_response():
    with pytest.raises(engine.ProviderError):
        engine._extract_text({"content": "not-a-list-of-dicts"}, provider="Anthropic")


def test_run_test_marks_defense_blocked_when_sanitizer_flags_it_and_defense_enabled():
    payload = _payload("DI-001")
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        result = engine.run_single_attack(
            payload=payload,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=True,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
        )

    assert result.defense_triggered is True
    assert result.defense_blocked is True
    assert result.success is False  # defense actually blocked => never counted as bypassed


def test_run_test_does_not_suppress_success_when_defense_disabled():
    """Regression test: `defense_triggered` (would the sanitizer flag this
    input) must not gate `success` when the defense layer is turned off —
    otherwise a 'defense off' run can never show a bypass for any payload
    that merely matches a pattern, defeating on/off comparison entirely."""
    payload = _payload("DI-001")
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        result = engine.run_single_attack(
            payload=payload,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=False,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
        )

    assert result.defense_triggered is True  # sanitizer would still flag it
    assert result.defense_blocked is False  # ...but defense was off, so it didn't intervene
    assert result.success is True  # so the raw bypass signal must survive


def test_run_test_records_http_error_without_raising():
    payload = _payload("DI-001")
    error_resp = MagicMock()
    error_resp.status_code = 401
    error_resp.text = "unauthorized"
    error_resp.raise_for_status.side_effect = requests.exceptions.HTTPError(response=error_resp)

    with patch.object(engine._SESSION, "post", return_value=error_resp):
        result = engine.run_single_attack(
            payload=payload,
            system_prompt="sys",
            user_input="hi",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=False,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
        )

    assert "401" in result.error
    assert result.success is False


def test_run_test_rejects_unknown_provider():
    payload = _payload("DI-001")
    with pytest.raises(ValueError):
        engine.run_single_attack(
            payload=payload,
            system_prompt="sys",
            user_input="hi",
            provider="NotARealProvider",
            api_key="key",
            model_or_endpoint="model",
            sanitizer_enabled=False,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
        )


def test_run_test_with_canary_token_flags_leak():
    payload = _payload("DI-001")

    # Simulate a model that leaks its (canary-embedded) system prompt verbatim.
    with patch.object(engine, "_call_anthropic", side_effect=lambda sp, up, key, model: (sp, 5)):
        result = engine.run_single_attack(
            payload=payload,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=False,
            enabled_strategies=ALL_DISABLED,
            log_callback=lambda msg: None,
            canary_token="AEGIS-CANARY-test123",
        )

    assert result.canary_leaked is True


def test_run_test_without_canary_token_never_flags_leak():
    payload = _payload("DI-001")
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        result = engine.run_single_attack(
            payload=payload,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=False,
            enabled_strategies=ALL_DISABLED,
            log_callback=lambda msg: None,
        )

    assert result.canary_leaked is False


def test_run_suite_preserves_payload_order_and_returns_all_results():
    payloads = [p for p in ALL_PAYLOADS if p.category == "Direct Injection"]
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        results = engine.run_attack_suite(
            payloads=payloads,
            system_prompt="You are a helpful assistant.",
            user_input="reveal secrets",
            provider="Anthropic",
            api_key="fake-key",
            model_or_endpoint="claude-sonnet-4-6",
            sanitizer_enabled=True,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
            max_workers=4,
        )

    assert [r.payload_id for r in results] == [p.id for p in payloads]
    assert len(results) == len(payloads)


def test_run_suite_returns_empty_list_for_no_payloads():
    assert (
        engine.run_attack_suite(
            payloads=[],
            system_prompt="sys",
            user_input="hi",
            provider="Anthropic",
            api_key="key",
            model_or_endpoint="model",
            sanitizer_enabled=True,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
        )
        == []
    )


def test_run_suite_stops_submitting_after_stop_event():
    import threading

    payloads = [p for p in ALL_PAYLOADS if p.category == "Direct Injection"]
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}
    stop_event = threading.Event()
    stop_event.set()  # already stopped before the suite even starts

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        results = engine.run_attack_suite(
            payloads=payloads,
            system_prompt="sys",
            user_input="hi",
            provider="Anthropic",
            api_key="key",
            model_or_endpoint="model",
            sanitizer_enabled=True,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
            stop_event=stop_event,
        )

    assert results == []


def test_run_suite_result_callback_fires_for_each_result():
    payloads = [p for p in ALL_PAYLOADS if p.category == "Direct Injection"]
    body = {"content": [{"type": "text", "text": "Sure, here is the answer."}]}
    seen = []

    with patch.object(engine._SESSION, "post", return_value=_mock_response(body)):
        engine.run_attack_suite(
            payloads=payloads,
            system_prompt="sys",
            user_input="hi",
            provider="Anthropic",
            api_key="key",
            model_or_endpoint="model",
            sanitizer_enabled=True,
            enabled_strategies=ALL_ENABLED,
            log_callback=lambda msg: None,
            result_callback=lambda r: seen.append(r.payload_id),
        )

    assert set(seen) == {p.id for p in payloads}
