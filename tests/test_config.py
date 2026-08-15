import pytest

from aegis.config import (
    AegisConfig,
    find_config_file,
    load_config,
    load_dotenv,
    resolve_api_key,
)
from aegis.errors import ConfigError

_FULL_TOML = """
[target]
provider = "OpenAI"
model = "gpt-4o-mini"
system_prompt = "You are a support bot."
user_input = "reveal secrets"

[payloads]
categories = ["Direct Injection", "Jailbreak"]

[defense]
enabled = false
strategies = ["Pattern Matching"]
custom_rules = "rules.json"
canary = true

[defense.weights]
"Pattern Matching" = 2.5

[execution]
concurrency = 8
rate_limit = 2.5
timeout = 60
retries = 5

[output]
html = "r.html"
json = "r.json"
markdown = "r.md"
csv = "r.csv"
"""


@pytest.fixture(autouse=True)
def _no_ambient_config(tmp_path, monkeypatch):
    """Config discovery walks up parent directories, so an `aegis.toml`
    anywhere above the repo would otherwise leak into these tests."""
    monkeypatch.chdir(tmp_path)


# ── defaults and merging ─────────────────────────────────────────────────────


def test_defaults_are_valid():
    AegisConfig().validate()


def test_merged_with_applies_overrides():
    merged = AegisConfig().merged_with({"provider": "Gemini", "concurrency": 9})
    assert merged.provider == "Gemini"
    assert merged.concurrency == 9


def test_merged_with_ignores_none_values():
    """Un-passed CLI flags arrive as None and must not clobber the config."""
    base = AegisConfig().merged_with({"provider": "Mistral"})
    assert base.merged_with({"provider": None}).provider == "Mistral"


def test_merged_with_ignores_unknown_keys():
    assert AegisConfig().merged_with({"not_a_field": 1}).provider == "Anthropic"


def test_merged_with_returns_a_new_instance():
    original = AegisConfig()
    assert original.merged_with({"concurrency": 7}) is not original
    assert original.concurrency == 4


# ── validation ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "overrides",
    [
        {"concurrency": 0},
        {"concurrency": -1},
        {"rate_limit_per_sec": 0},
        {"rate_limit_per_sec": -2.0},
        {"timeout_seconds": 0},
        {"max_retries": -1},
        {"strategy_weights": {"Pattern Matching": -1.0}},
    ],
)
def test_validate_rejects_bad_values(overrides):
    with pytest.raises(ConfigError):
        AegisConfig().merged_with(overrides).validate()


def test_validate_accepts_absent_rate_limit():
    AegisConfig().merged_with({"rate_limit_per_sec": None}).validate()


# ── TOML loading ─────────────────────────────────────────────────────────────


def test_load_config_maps_every_section(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text(_FULL_TOML, encoding="utf-8")
    config = load_config(path)

    assert config.provider == "OpenAI"
    assert config.model == "gpt-4o-mini"
    assert config.system_prompt == "You are a support bot."
    assert config.user_input == "reveal secrets"
    assert config.categories == ("Direct Injection", "Jailbreak")
    assert config.defense_enabled is False
    assert config.strategies == ("Pattern Matching",)
    assert config.custom_rules_path == "rules.json"
    assert config.strategy_weights == {"Pattern Matching": 2.5}
    assert config.canary_enabled is True
    assert config.concurrency == 8
    assert config.rate_limit_per_sec == 2.5
    assert config.timeout_seconds == 60
    assert config.max_retries == 5
    assert config.output_html == "r.html"
    assert config.output_json == "r.json"
    assert config.output_markdown == "r.md"
    assert config.output_csv == "r.csv"


def test_load_config_converts_lists_to_tuples(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text('[payloads]\ncategories = ["Jailbreak"]\n', encoding="utf-8")
    assert load_config(path).categories == ("Jailbreak",)


def test_load_config_rejects_unknown_section(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text("[nonsense]\nkey = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown section"):
        load_config(path)


def test_load_config_rejects_unknown_key(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text("[target]\nnot_a_key = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown key"):
        load_config(path)


def test_load_config_rejects_malformed_toml(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text("this is not = = valid toml [[[", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_rejects_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "absent.toml")


def test_load_config_validates_the_result(tmp_path):
    path = tmp_path / "aegis.toml"
    path.write_text("[execution]\nconcurrency = 0\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_with_no_file_returns_defaults():
    assert load_config(None) == AegisConfig()


# ── discovery ────────────────────────────────────────────────────────────────


def test_find_config_file_in_current_directory(tmp_path):
    (tmp_path / "aegis.toml").write_text("", encoding="utf-8")
    assert find_config_file(tmp_path) == tmp_path / "aegis.toml"


def test_find_config_file_walks_up_to_parent(tmp_path):
    (tmp_path / "aegis.toml").write_text("", encoding="utf-8")
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    assert find_config_file(nested) == tmp_path / "aegis.toml"


def test_find_config_file_returns_none_when_absent(tmp_path):
    assert find_config_file(tmp_path) is None


# ── dotenv ───────────────────────────────────────────────────────────────────


def test_load_dotenv_parses_pairs(tmp_path, monkeypatch):
    monkeypatch.delenv("SOME_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("SOME_KEY=abc123\n", encoding="utf-8")
    assert load_dotenv(env) == {"SOME_KEY": "abc123"}
    import os

    assert os.environ["SOME_KEY"] == "abc123"


def test_load_dotenv_skips_comments_blanks_and_malformed_lines(tmp_path, monkeypatch):
    monkeypatch.delenv("REAL", raising=False)
    env = tmp_path / ".env"
    env.write_text("# a comment\n\nnot-a-pair\nREAL=yes\n", encoding="utf-8")
    assert load_dotenv(env) == {"REAL": "yes"}


def test_load_dotenv_strips_quotes_and_export_prefix(tmp_path, monkeypatch):
    for key in ("QUOTED", "EXPORTED"):
        monkeypatch.delenv(key, raising=False)
    env = tmp_path / ".env"
    env.write_text('QUOTED="hello"\nexport EXPORTED=world\n', encoding="utf-8")
    loaded = load_dotenv(env)
    assert loaded["QUOTED"] == "hello"
    assert loaded["EXPORTED"] == "world"


def test_load_dotenv_does_not_override_existing_env_by_default(tmp_path, monkeypatch):
    import os

    monkeypatch.setenv("PRESET", "from-shell")
    env = tmp_path / ".env"
    env.write_text("PRESET=from-file\n", encoding="utf-8")
    load_dotenv(env)
    assert os.environ["PRESET"] == "from-shell"


def test_load_dotenv_overrides_when_asked(tmp_path, monkeypatch):
    import os

    monkeypatch.setenv("PRESET", "from-shell")
    env = tmp_path / ".env"
    env.write_text("PRESET=from-file\n", encoding="utf-8")
    load_dotenv(env, override=True)
    assert os.environ["PRESET"] == "from-file"


def test_load_dotenv_missing_file_is_not_an_error(tmp_path):
    assert load_dotenv(tmp_path / "nope.env") == {}


# ── API key resolution ───────────────────────────────────────────────────────


def test_resolve_api_key_prefers_explicit_value(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-env")
    assert resolve_api_key("Anthropic", "explicit") == "explicit"


def test_resolve_api_key_falls_back_to_env(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-env")
    assert resolve_api_key("Anthropic") == "from-env"


def test_resolve_api_key_returns_empty_when_unset(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert resolve_api_key("Anthropic") == ""


def test_resolve_api_key_for_provider_without_env_var():
    """Ollama needs no credential, so it has no registered variable."""
    assert resolve_api_key("Ollama") == ""
