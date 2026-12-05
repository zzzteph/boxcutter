"""Which tools can actually run in this image.

A tool that wraps an external binary only works if that binary is present, which
is not guaranteed (running the code outside the Docker image, or a binary that
failed to install), so the CLI checks at runtime which tools are usable:
``--list`` hides the rest, and running one (or a workflow step that needs one)
fails honestly instead of faking an empty result.

Tools not listed here are pure-Python and always available.
"""

from __future__ import annotations

import os
import shutil

# tool NAME -> requirement: a binary on PATH, or an absolute path to a script.
REQUIREMENTS: dict[str, str] = {
    "subfinder": "subfinder",
    "dnsx": "dnsx",
    "dns-brute": "dnsx",
    "httpx": "httpx",
    "katana-crawl": "katana",
    "nuclei": "nuclei",
    "sqlmap": "/usr/share/sqlmap/sqlmap.py",
    "harvest": "env:CHROMIUM_PATH|chromium-browser|chromium",
}


def requirement_for(name: str) -> str | None:
    """The external requirement for tool ``name`` (None if pure-Python)."""
    return REQUIREMENTS.get(name)


def available(requirement: str | None) -> bool:
    if not requirement:
        return True
    if "|" in requirement:                     # alternatives, e.g. "chromium-browser|chromium"
        return any(available(r) for r in requirement.split("|"))
    if requirement.startswith("env:"):         # a path given in an env var (e.g. CHROMIUM_PATH)
        path = os.environ.get(requirement[4:], "")
        return bool(path) and os.path.exists(path)
    if requirement.startswith("py:"):          # a Python module (e.g. py:playwright)
        import importlib.util
        return importlib.util.find_spec(requirement[3:]) is not None
    if os.path.isabs(requirement):
        return os.path.exists(requirement)
    return shutil.which(requirement) is not None


def name_available(name: str) -> bool:
    """True when tool ``name``'s requirement is satisfied in this image."""
    return available(REQUIREMENTS.get(name))
