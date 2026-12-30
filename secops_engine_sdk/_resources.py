"""Locate data files shipped inside the ``secops_engine_sdk`` package.

Uses :mod:`importlib.resources` so the same code works from a source checkout, an editable
install and an installed wheel, instead of walking up from ``__file__``. Data is read from
the filesystem (directories are scanned with ``rglob``), so zipped installs are not supported.
"""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path


def package_path(*parts: str) -> Path:
    """Filesystem path of a file or directory inside the package, e.g. ``package_path("knowledge")``."""
    resource = files("secops_engine_sdk").joinpath(*parts)
    path = Path(str(resource))
    if not path.exists():
        raise FileNotFoundError(f"Package data not found: secops_engine_sdk/{'/'.join(parts)}")
    return path
