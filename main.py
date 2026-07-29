#!/usr/bin/env python3
"""Prompt Injection Attack & Defense Framework — launch GUI."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    try:
        from gui.app import App
    except ImportError as exc:
        print(
            "Failed to import the GUI. Make sure dependencies are installed:\n"
            "  pip install -r requirements.txt\n"
            f"Original error: {exc}",
            file=sys.stderr,
        )
        return 1

    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
