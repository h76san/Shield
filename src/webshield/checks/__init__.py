"""Check registry.

Every module in this package is imported on first use, which registers all
:class:`BaseCheck` subclasses. Third-party packages can also contribute checks
through the ``webshield.checks`` entry-point group::

    [project.entry-points."webshield.checks"]
    my_check = "my_package.my_module"
"""

from __future__ import annotations

import importlib
import pkgutil
from importlib.metadata import entry_points

from webshield.checks.base import REGISTRY, BaseCheck

__all__ = ["BaseCheck", "all_checks", "get_checks"]

_loaded = False


def _load() -> None:
    global _loaded
    if _loaded:
        return
    for module in pkgutil.iter_modules(__path__):
        if module.name != "base":
            importlib.import_module(f"{__name__}.{module.name}")
    for ep in entry_points(group="webshield.checks"):  # pragma: no cover - needs plugins
        try:
            ep.load()
        except Exception as exc:
            import warnings

            warnings.warn(f"failed to load WebShield plugin {ep.name!r}: {exc}", stacklevel=2)
    _loaded = True


def all_checks() -> dict[str, type[BaseCheck]]:
    """Return every registered check, keyed and sorted by name."""
    _load()
    return dict(sorted(REGISTRY.items()))


def get_checks(only: list[str] | None = None) -> list[BaseCheck]:
    """Instantiate the selected checks (all of them when ``only`` is empty)."""
    available = all_checks()
    if not only:
        return [cls() for cls in available.values()]
    unknown = [n for n in only if n not in available]
    if unknown:
        raise KeyError(f"unknown check(s): {', '.join(unknown)}. Available: {', '.join(available)}")
    return [available[n]() for n in dict.fromkeys(only)]
