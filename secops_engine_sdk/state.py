"""Where the SDK keeps local runtime state (work queue, evidence store, knowledge store, chat).

One location, outside any checkout or ``site-packages``:

* ``SECOPS_STATE_ROOT`` if set (must come from the process environment; ``.env`` files cannot set it),
* otherwise ``~/.secops/state``.

Components keep their own sub-directories under it (``work_queue/``, ``evidence_fabric/``,
``knowledge/``, ``chat/``). The SOC ledger is separate (``SECOPS_LEDGER_ROOT``, default
``~/.secops/ledger``).
"""

from __future__ import annotations

import os
from pathlib import Path

STATE_ROOT_ENV_VAR = "SECOPS_STATE_ROOT"
DEFAULT_STATE_ROOT = Path("~/.secops/state")


def state_root() -> Path:
    """Resolved state directory (not created here; components create what they need)."""
    raw = os.environ.get(STATE_ROOT_ENV_VAR, "").strip()
    return (Path(raw) if raw else DEFAULT_STATE_ROOT).expanduser().resolve()
