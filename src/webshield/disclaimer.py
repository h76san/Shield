"""First-run legal disclaimer."""

from __future__ import annotations

import os
from pathlib import Path

import typer

DISCLAIMER = (
    "WebShield performs passive, non-intrusive checks using ordinary HTTP requests.\n"
    "Only scan websites you own or have explicit written permission to test.\n"
    "Unauthorised scanning may be illegal in your jurisdiction. You are solely\n"
    "responsible for how you use this tool."
)


def config_dir() -> Path:
    override = os.environ.get("WEBSHIELD_CONFIG_DIR")
    return Path(override) if override else Path(typer.get_app_dir("webshield"))


def marker_path() -> Path:
    return config_dir() / "disclaimer-accepted"


def needs_disclaimer() -> bool:
    return not marker_path().exists()


def mark_shown() -> None:
    path = marker_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("The WebShield disclaimer was shown on first run.\n", encoding="utf-8")
    except OSError:  # pragma: no cover - read-only home, containers, ...
        pass
