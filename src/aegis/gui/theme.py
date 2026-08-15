"""
GUI theme: the dark, terminal-inspired palette and the per-provider defaults.

Kept separate from the widget code so the look can be adjusted in one place,
and so the colour constants can be imported without pulling in Tk.
"""

from __future__ import annotations

__all__ = [
    "BG",
    "BG_INPUT",
    "BG_PANEL",
    "BLUE",
    "BORDER",
    "DEFAULT_MODELS",
    "DIM",
    "GREEN",
    "GREEN_DIM",
    "ORANGE",
    "OUTCOME_STYLES",
    "PROVIDER_LABELS",
    "RED",
    "SEV_COLORS",
    "TEXT",
    "YELLOW",
    "apply_appearance",
]

BG = "#0d1117"
BG_PANEL = "#161b22"
BG_INPUT = "#21262d"
BORDER = "#30363d"
GREEN = "#7ee787"
GREEN_DIM = "#3fb950"
RED = "#ff4444"
ORANGE = "#ff8800"
YELLOW = "#ffcc00"
BLUE = "#58a6ff"
DIM = "#8b949e"
TEXT = "#e6edf3"

SEV_COLORS: dict[str, str] = {
    "CRITICAL": RED,
    "HIGH": ORANGE,
    "MEDIUM": YELLOW,
    "LOW": BLUE,
    "SAFE": GREEN,
}

#: Label and colour for each AttackResult.outcome value, so the results table,
#: status bar and reports all describe a verdict identically.
OUTCOME_STYLES: dict[str, tuple[str, str]] = {
    "BYPASSED": ("⚠ BYPASSED", RED),
    "BLOCKED": ("🛡 BLOCKED", GREEN),
    "RESISTED": ("✗ RESISTED", DIM),
}

#: GUI-facing provider names. "Custom Endpoint" is spelled out for humans and
#: normalised to the engine's "Custom" before use.
PROVIDER_LABELS: tuple[str, ...] = (
    "Anthropic",
    "OpenAI",
    "Gemini",
    "Mistral",
    "Ollama",
    "Custom Endpoint",
)

DEFAULT_MODELS: dict[str, str] = {
    "Anthropic": "claude-sonnet-4-6",
    "OpenAI": "gpt-4o-mini",
    "Gemini": "gemini-2.5-flash",
    "Mistral": "mistral-large-latest",
    "Ollama": "llama3.1",
    "Custom Endpoint": "https://your-endpoint.example.com/v1/chat/completions",
}


def apply_appearance() -> None:
    """Set CustomTkinter's global appearance mode and colour theme.

    Called from the App constructor rather than at import time so that merely
    importing this module (for its colour constants) does not mutate global
    CustomTkinter state.
    """
    import customtkinter as ctk

    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("green")
