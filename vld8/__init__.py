"""vld8 — dev tooling for Claude Code (formerly Scrutineer).

This package wires the vld8 tools into a single setup step. The deterministic
work (copying the static skills with the right names and running the two
generators) lives in :mod:`vld8.installer`, and is shared by both front doors:

* the ``vld8 install`` CLI (also reachable after ``pip install vld8``)
* the ``/vld8-setup`` skill, which Claude runs inside Claude Code

The only step the shared core cannot do by itself is the agentic service-map
crawl. See :mod:`vld8.servicemap` for how each front door supplies one.
"""

import tomllib
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path


# Single source of truth is pyproject's [project].version. Read the repo's
# pyproject.toml when running from a source tree (so both clone runs and preview
# markers report the real version instead of 0.0.0+unknown), and fall back to
# installed package metadata in a built wheel where _assets/ is bundled.
def _resolve_version() -> str:
    pkg_dir = Path(__file__).resolve().parent
    if not (pkg_dir / "_assets" / "generate-peer-review").is_dir():
        pyproject = pkg_dir.parent / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except OSError, tomllib.TOMLDecodeError:
                data = None
            if isinstance(data, dict):
                project = data.get("project")
                if isinstance(project, dict) and project.get("name") == "vld8":
                    ver = project.get("version")
                    if isinstance(ver, str):
                        ver = ver.strip()
                        if ver and not any(ch.isspace() or ch == "`" for ch in ver):
                            return ver
    try:
        return _pkg_version("vld8")
    except PackageNotFoundError:  # running without package metadata or pyproject.toml
        return "0.0.0+unknown"


__version__ = _resolve_version()

from .installer import InstallResult, install  # noqa: E402

__all__ = ["install", "InstallResult"]
