"""Feed lifecycle writes: create, update, delete, enable, disable, generate_secret.

Behaviour verified live on gus-sdl (2026-12-31, temporary HTTPS_PUSH_WEBHOOK feed on
CUSTOM_CSV_LOG; tenant restored):

- create returns the feed directly (no long-running operation) and it is ACTIVE at once.
- PATCH needs an ``updateMask``: without one the request is treated as a full replace
  (400 "malformed resource name" for the missing logType). Masked ``details.*`` updates
  must still carry ``details.logType`` / ``feedSourceType`` (same 400 otherwise). ``state`` is not maskable
  (400 "unsupported update_mask"); use enable / disable.
- ``:enable`` / ``:disable`` return the feed and are idempotent.
- ``:generateSecret`` returns ``{"secret": <64 chars>}`` and rotates on every call.
- delete returns ``{}``; the feed is 404 afterwards.
- The settings object key is not derivable from the source type (GOOGLE_CLOUD_STORAGE_V2
  uses ``gcsV2Settings``; API feeds use vendor keys), so it is read from the feed log type
  schema (``details.<snake_key>.<field>`` field paths), which also marks required fields
  and ``STRING_SECRET`` fields.
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from secops_engine_sdk.engine.domain import FeedWriteResult

_LOG_TYPE_RE = re.compile(r"^[A-Z0-9_]+$")
_SOURCE_TYPE_RE = re.compile(r"^[A-Z0-9_]+$")
_SENSITIVE_KEY_RE = re.compile(r"secret|password|token|credential|private_?key|access_?key|api_?key|client_?secret",
                               re.IGNORECASE)
REDACTED = "[REDACTED]"
MAX_SCHEMA_PAGES = 20


def _snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(p[:1].upper() + p[1:] for p in rest)


def normalize_feed_id(feed_id: Any) -> str:
    if not isinstance(feed_id, str) or not feed_id.strip():
        raise ValueError(f"feed_id is required, got {feed_id!r}")
    fid = feed_id.strip()
    if "/feeds/" in fid:
        fid = fid.split("/feeds/", 1)[1]
    if not fid or "/" in fid or any(c.isspace() for c in fid):
        raise ValueError(f"Invalid feed_id {feed_id!r}")
    return fid


def redact(obj: Any, secret_paths: Optional[Set[str]] = None, _path: str = "") -> Any:
    """Copies ``obj`` replacing credential-looking or schema STRING_SECRET values."""
    secret_paths = secret_paths or set()
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            path = f"{_path}.{_snake(k)}" if _path else _snake(k)
            if (_SENSITIVE_KEY_RE.search(k) or path in secret_paths) and not isinstance(v, (dict, list)):
                out[k] = REDACTED if v not in (None, "") else v
            else:
                out[k] = redact(v, secret_paths, path)
        return out
    if isinstance(obj, list):
        return [redact(x, secret_paths, _path) for x in obj]
    return obj


def _flatten(obj: Dict[str, Any], prefix: str = "") -> Set[str]:
    paths: Set[str] = set()
    for k, v in obj.items():
        p = f"{prefix}.{_snake(k)}" if prefix else _snake(k)
        paths.add(p)
        if isinstance(v, dict):
            paths |= _flatten(v, p)
    return paths


class FeedLifecycleWorkflow:
    """Feed writes with the safety checks described in the module docstring."""

    def __init__(self, adapter: Any):
        self.adapter = adapter
        self._schema_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]] = {}

    # ------------------------------------------------------------------ helpers

    def _instance(self) -> str:
        return f"projects/{self.adapter.project_number}/locations/{self.adapter.location}/instances/{self.adapter.customer_id}"

    def _log_type_parts(self, log_type: str) -> Tuple[str, str]:
        if not isinstance(log_type, str) or not log_type.strip():
            raise ValueError("log_type is required.")
        name = log_type.strip()
        if "/logTypes/" in name:
            name = name.split("/logTypes/", 1)[1].split("/", 1)[0]
        name = name.upper()
        if not _LOG_TYPE_RE.match(name):
            raise ValueError(f"Invalid log_type {log_type!r}: expected an ID such as OKTA or a .../logTypes/<ID> name.")
        return name, f"{self._instance()}/logTypes/{name}"

    def log_type_schema(self, source_type: str, log_type_id: str) -> Optional[Dict[str, Any]]:
        """Finds the feed log type schema for (source type, log type), or None."""
        key = (source_type, log_type_id)
        if key in self._schema_cache:
            return self._schema_cache[key]
        token: Optional[str] = None
        found: Optional[Dict[str, Any]] = None
        for _ in range(MAX_SCHEMA_PAGES):
            res = self.adapter.list_feed_log_type_schemas(source_type, page_size=1000, page_token=token,
                                                         omit_details_fields=False)
            for item in res.get("logTypeSchemas", []) or []:
                if isinstance(item, dict) and item.get("logType") == log_type_id:
                    found = item
                    break
            token = res.get("nextPageToken") or None
            if found or not token:
                break
        self._schema_cache[key] = found
        return found

    @staticmethod
    def _schema_fields(schema: Dict[str, Any]) -> Tuple[Optional[str], List[Tuple[str, str]], Set[str]]:
        """Returns (settings snake key, required (rel path, label), secret rel paths)."""
        settings_key = None
        required: List[Tuple[str, str]] = []
        secrets: Set[str] = set()
        for f in schema.get("detailsFieldSchemas", []) or []:
            path = str(f.get("fieldPath", ""))
            parts = path.split(".")
            if len(parts) < 3 or parts[0] != "details":
                continue
            settings_key = settings_key or parts[1]
            rel = ".".join(parts[2:])
            if f.get("required"):
                required.append((rel, str(f.get("displayName") or rel)))
            if f.get("type") == "STRING_SECRET":
                secrets.add(f"details.{parts[1]}.{rel}")
        return settings_key, required, secrets

    def _feed_info(self, raw: Dict[str, Any]) -> Dict[str, str]:
        details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
        return {
            "display_name": str(raw.get("displayName", "")),
            "state": raw.get("state"),
            "source": str(details.get("feedSourceType", "")),
            "log_type": str(details.get("logType", "")).rsplit("/", 1)[-1],
        }

    def _result(self, action: str, feed_id: str, raw: Optional[Dict[str, Any]], secrets: Optional[Set[str]] = None,
                **extra: Any) -> FeedWriteResult:
        raw = raw or {}
        info = self._feed_info(raw)
        return FeedWriteResult(action=action, feed_id=feed_id, display_name=info["display_name"], state=info["state"],
                               feed_source_type=info["source"], log_type=info["log_type"],
                               feed=redact(raw, secrets), **extra)

    def _get(self, feed_id: str) -> Dict[str, Any]:
        res = self.adapter.get_feed(feed_id)
        if not isinstance(res, dict):
            raise RuntimeError(f"Unexpected get_feed response: {type(res).__name__}")
        return res

    # ------------------------------------------------------------------ actions

    def create(
        self,
        display_name: str,
        log_type: str,
        source_type: str,
        settings: Optional[Dict[str, Any]] = None,
        namespace: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        details: Optional[Dict[str, Any]] = None,
        validate_schema: bool = True,
    ) -> FeedWriteResult:
        if not isinstance(display_name, str) or not display_name.strip():
            raise ValueError("display_name is required.")
        src = str(source_type or "").strip().upper()
        if not _SOURCE_TYPE_RE.match(src):
            raise ValueError(f"Invalid source_type {source_type!r}: expected e.g. HTTPS_PUSH_WEBHOOK, AMAZON_S3_V2.")
        lt_id, lt_name = self._log_type_parts(log_type)
        secrets: Set[str] = set()
        warnings: List[str] = []
        if details is not None:
            if not isinstance(details, dict):
                raise ValueError("details must be a dict.")
            body_details = dict(details)
            body_details.setdefault("feedSourceType", src)
            body_details.setdefault("logType", lt_name)
            warnings.append("Raw details passed through without schema checks.")
        else:
            if settings is not None and not isinstance(settings, dict):
                raise ValueError("settings must be a dict of the source type's settings fields.")
            settings = settings or {}
            settings_key = None
            if validate_schema:
                schema = self.log_type_schema(src, lt_id)
                if schema is None:
                    raise ValueError(f"No feed schema for source type {src} and log type {lt_id}: the pair is not "
                                     "supported, or pass details=... / validate_schema=False.")
                settings_key, required, secrets = self._schema_fields(schema)
                have = _flatten(settings)
                missing = [label for rel, label in required if rel not in have]
                if missing:
                    raise ValueError(f"Missing required {src} settings for {lt_id}: {', '.join(missing)}.")
            if not settings_key:
                if settings:
                    raise ValueError("Cannot determine the settings key without a schema; pass details=... instead.")
                settings_key = _snake(re.sub(r"_", " ", src).title().replace(" ", "")) + "_settings"
                warnings.append(f"Settings key guessed as {settings_key}.")
            body_details = {"feedSourceType": src, "logType": lt_name, _camel(settings_key): settings}
        if namespace:
            body_details["assetNamespace"] = namespace
        if labels:
            if not isinstance(labels, dict):
                raise ValueError("labels must be a dict of key -> value.")
            body_details["labels"] = {str(k): str(v) for k, v in labels.items()}
        created = self.adapter.create_feed({"displayName": display_name.strip(), "details": body_details})
        fid = str(created.get("name", "")).rsplit("/", 1)[-1]
        if not fid:
            raise RuntimeError("create_feed returned no feed name.")
        warnings.append("The feed is ACTIVE immediately; disable_feed pauses it.")
        if src.startswith("HTTPS_PUSH"):
            warnings.append("Push feed: senders need credentials (generate_feed_secret for webhook-style auth).")
        return self._result("create", fid, created, secrets, warnings=warnings)

    def update(
        self,
        feed_id: str,
        display_name: Optional[str] = None,
        settings: Optional[Dict[str, Any]] = None,
        namespace: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        feed_patch: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> FeedWriteResult:
        fid = normalize_feed_id(feed_id)
        current = self._get(fid)
        details = current.get("details") if isinstance(current.get("details"), dict) else {}
        if feed_patch is not None:
            if not update_mask:
                raise ValueError("feed_patch requires an explicit update_mask.")
            body, mask = dict(feed_patch), update_mask
        else:
            body = {}
            masks: List[str] = []
            body_details: Dict[str, Any] = {}
            if display_name is not None:
                if not str(display_name).strip():
                    raise ValueError("display_name cannot be empty.")
                body["displayName"] = str(display_name).strip()
                masks.append("display_name")
            if settings is not None:
                keys = [k for k in details if k.endswith("Settings")]
                if len(keys) != 1:
                    raise ValueError(f"Cannot find the feed's settings object ({keys}); use feed_patch + update_mask.")
                body_details[keys[0]] = settings
                masks.append(f"details.{_snake(keys[0])}")
            if namespace is not None:
                body_details["assetNamespace"] = namespace
                masks.append("details.asset_namespace")
            if labels is not None:
                body_details["labels"] = {str(k): str(v) for k, v in labels.items()}
                masks.append("details.labels")
            if body_details:
                # The server validates details.logType (and source type) even for masked
                # details updates (400 "malformed resource name" without them; verified live).
                body_details.setdefault("logType", details.get("logType"))
                body_details.setdefault("feedSourceType", details.get("feedSourceType"))
                body["details"] = body_details
            mask = ",".join(masks)
        if not mask:
            raise ValueError("Nothing to update: pass display_name, settings, namespace, labels or feed_patch.")
        if "state" in [m.strip() for m in mask.split(",")]:
            raise ValueError("state cannot be updated (server: unsupported update_mask); use enable_feed / disable_feed.")
        updated = self.adapter.update_feed(fid, body, mask)
        return self._result("update", fid, updated, update_mask=mask, previous_feed=redact(current),
                            previous_state=current.get("state"))

    def delete(self, feed_id: str, confirm: bool = False) -> FeedWriteResult:
        fid = normalize_feed_id(feed_id)
        if not confirm:
            raise ValueError("Deleting a feed is permanent and stops its ingestion; pass confirm=True.")
        current = self._get(fid)
        self.adapter.delete_feed(fid)
        result = self._result("delete", fid, current, previous_state=current.get("state"),
                              previous_feed=redact(current))
        result.state = None
        result.feed = {}
        result.warnings.append("Deleted. previous_feed holds the configuration (credentials redacted).")
        return result

    def _set_state(self, action: str, feed_id: str) -> FeedWriteResult:
        fid = normalize_feed_id(feed_id)
        current = self._get(fid)
        target = "ACTIVE" if action == "enable" else "INACTIVE"
        if current.get("state") == target:
            return self._result(action, fid, current, previous_state=current.get("state"),
                                warnings=[f"Feed was already {target}; no change."])
        res = self.adapter.enable_feed(fid) if action == "enable" else self.adapter.disable_feed(fid)
        return self._result(action, fid, res, previous_state=current.get("state"))

    def enable(self, feed_id: str) -> FeedWriteResult:
        return self._set_state("enable", feed_id)

    def disable(self, feed_id: str) -> FeedWriteResult:
        return self._set_state("disable", feed_id)

    def generate_secret(self, feed_id: str, confirm_rotation: bool = False) -> FeedWriteResult:
        fid = normalize_feed_id(feed_id)
        if not confirm_rotation:
            raise ValueError("Generating a feed secret replaces the current one, so existing senders stop "
                             "authenticating until updated; pass confirm_rotation=True.")
        current = self._get(fid)
        info = self._feed_info(current)
        if not info["source"].startswith("HTTPS_PUSH"):
            raise ValueError(f"Feed {fid} is {info['source'] or 'unknown'}; secrets apply to HTTPS push feeds.")
        res = self.adapter.generate_feed_secret(fid)
        secret = res.get("secret")
        if not secret:
            raise RuntimeError("generate_feed_secret returned no secret.")
        result = self._result("generate_secret", fid, current, previous_state=current.get("state"))
        result.secret = str(secret)
        result.warnings.append("New secret shown once; the previous secret no longer works.")
        return result
