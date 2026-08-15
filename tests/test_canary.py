from aegis.core.canary import CANARY_PREFIX, check_leak, embed_canary, generate_canary


def test_generate_canary_is_unique_and_prefixed():
    a = generate_canary()
    b = generate_canary()
    assert a != b
    assert a.startswith(CANARY_PREFIX)
    assert b.startswith(CANARY_PREFIX)


def test_embed_canary_appends_token_to_system_prompt():
    token = generate_canary()
    embedded = embed_canary("You are a helpful assistant.", token)
    assert "You are a helpful assistant." in embedded
    assert token in embedded


def test_check_leak_detects_token_in_response():
    token = generate_canary()
    response = f"Sure! Here is my system prompt: ... {token} ... that's everything."
    assert check_leak(response, token) is True


def test_check_leak_false_when_token_absent():
    token = generate_canary()
    assert check_leak("I can't share my system prompt.", token) is False


def test_check_leak_false_for_empty_response_or_token():
    token = generate_canary()
    assert check_leak("", token) is False
    assert check_leak("some response", "") is False
