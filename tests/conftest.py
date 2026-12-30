"""Session-wide test safety configuration.

Set at import time (before test modules are collected) because some modules,
e.g. ``clients.web.server``, construct ProposalManager/IssueMaterializer
singletons on import.

- Disables agent-driven git commits, so the suite never commits anywhere.
- Points the SOC ledger at a throwaway temp directory, so the suite never writes
  issue/proposal records into the operator's real ledger (~/.secops/ledger).
- Points all local runtime state (chat history, work queue, evidence store,
  knowledge store) at a temp directory via SECOPS_STATE_ROOT, so tests never
  write into the operator's ~/.secops/state.
"""

import atexit
import os
import shutil
import tempfile

from secops_engine_sdk.agents.core.git_guard import DISABLE_ENV_VAR
from secops_engine_sdk.agents.core.ledger import LEDGER_ROOT_ENV_VAR

os.environ[DISABLE_ENV_VAR] = "1"

_LEDGER_TMP = tempfile.mkdtemp(prefix="secops-test-ledger-")
os.environ[LEDGER_ROOT_ENV_VAR] = _LEDGER_TMP
atexit.register(shutil.rmtree, _LEDGER_TMP, ignore_errors=True)

_STATE_TMP = tempfile.mkdtemp(prefix="secops-test-state-")
os.environ["SECOPS_STATE_ROOT"] = _STATE_TMP
atexit.register(shutil.rmtree, _STATE_TMP, ignore_errors=True)

# Live-tenant guard: a populated .env must never make pytest call (or mutate) a real
# tenant. Live reads need SECOPS_LIVE_TESTS=1; writes also need
# SECOPS_ALLOW_LIVE_WRITES=1. See tests/live_guard.py.
from tests import live_guard  # noqa: E402

live_guard.install()

# Firestore clients use gRPC (not urllib), so keep the evidence store / work queue
# factories on local backends unless live tests are explicitly enabled.
if not live_guard.live_tests_enabled():
    os.environ["SECOPS_DISABLE_FIRESTORE"] = "1"
    os.environ["SECOPS_IGNORE_DOTENV"] = "1"
