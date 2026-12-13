"""Read local gateway signature suppressions."""

import hashlib
import ipaddress
import json
import os
import re
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

from ..api.client import UniFiClient
from ..config import APIType, Settings
from ..utils import APIError, validate_site_id
from ..utils.tool_kind import read_tool, write_tool
from ..utils.validators import validate_confirmation, coerce_bool


@read_tool
async def list_ips_suppressions(site_id: str, settings: Settings) -> list[dict[str, Any]]:
    """List IPS signature exceptions and tracking scopes on a local site."""
    site_id = validate_site_id(site_id)
    if settings.api_type != APIType.LOCAL:
        raise NotImplementedError("IPS suppression inspection requires a local controller")
    async with UniFiClient(settings) as client:
        if not client.is_authenticated:
            await client.authenticate()
        response = await client.get(f"/ea/sites/{site_id}/get/setting/ips_suppression")

    return _visible(_document(response))


def _document(response):
    if isinstance(response, dict):
        meta = response.get("meta", {})
        if not isinstance(meta, dict) or meta.get("rc", "ok") != "ok":
            raise APIError("Controller rejected IPS suppression read")
        response = response.get("data")
    if not isinstance(response, list) or any(not isinstance(r, dict) for r in response):
        raise APIError("Invalid IPS suppression response")
    rows = [r for r in response if r.get("key") == "ips_suppression"]
    if len(rows) != 1 or not isinstance(rows[0].get("alerts"), list):
        raise APIError("IPS suppression list unavailable or ambiguous")
    return rows[0]


def _visible(doc):
    result = []
    for rule in doc["alerts"]:
        if (not isinstance(rule, dict) or type(rule.get("id")) is not int
                or rule.get("type") not in ("all", "track")):
            raise APIError("Unsupported signature record")
        item = {k: rule[k] for k in ("gid", "id", "category", "signature", "type") if k in rule}
        if rule["type"] == "track":
            scopes = rule.get("tracking")
            if not isinstance(scopes, list) or not scopes:
                raise APIError("Missing tracking scope")
            item["tracking"] = []
            for scope in scopes:
                if (not isinstance(scope, dict) or scope.get("mode") not in ("ip", "network", "subnet")
                        or scope.get("direction") not in ("src", "dest", "both")
                        or not isinstance(scope.get("value"), str) or not scope["value"]):
                    raise APIError("Unknown tracking scope")
                item["tracking"].append({k: scope[k] for k in ("direction", "mode", "value")})
        result.append(item)
    return result

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _plan(doc, operation, gid, sid, rule):
    if any(type(i) is not int or i <= 0 for i in (gid, sid)):
        raise ValueError("Positive integer signature identity required")
    visible = _visible(doc)
    matches = [i for i, r in enumerate(visible) if (r.get("gid", 1), r["id"]) == (gid, sid)]
    if operation not in ("create", "edit", "remove") or len(matches) != int(operation != "create"):
        raise ValueError("Duplicate, missing or ambiguous signature")
    result = deepcopy(doc)
    alerts = result["alerts"]
    before = visible[matches[0]] if matches else None
    if operation == "remove":
        if rule is not None:
            raise ValueError("Removal takes no replacement")
        alerts.pop(matches[0])
        return result, before, None
    if not isinstance(rule, dict) or set(rule) - {"category", "signature", "type", "tracking"}:
        raise ValueError("Supply only replacement fields, without signature identifiers")
    after = dict(rule, gid=gid, id=sid)
    if not isinstance(rule.get("category"), str) or not re.fullmatch("[a-zA-Z0-9_-]+", rule["category"]):
        raise ValueError("Invalid category")
    if not isinstance(rule.get("signature",""), str):
        raise ValueError("Invalid signature description")
    if rule.get("type") == "all" and "tracking" in rule:
        raise ValueError("Global scope cannot include tracking")
    _visible({"alerts":[after]})
    for scope in rule.get("tracking", []):
        if set(scope) != {"mode","direction","value"}:
            raise ValueError("Unexpected tracking field")
        v = scope["value"]
        if scope["mode"] == "ip":
            ipaddress.ip_address(v)
        elif scope["mode"] == "subnet":
            ipaddress.ip_network(v, strict=True)
        elif not re.fullmatch("[0-9a-fA-F]{24}",v):
            raise ValueError("Legacy network ID required")
    if before:
        old = alerts[matches[0]]
        if old != before or before == after:
            raise ValueError("Unmodeled fields or unchanged rule")
        if "signature" in old:
            after.setdefault("signature",old["signature"])
        alerts[matches[0]] = after
    else:
        alerts.append(after)
    return result, before, after


def _preview(settings, site, doc, change, expires):
    result, before, after = _plan(doc, **change)
    return result, dict(version=1, controller=settings.local_host, port=settings.local_port,
        site=site, change=change, before=before, after=after, expires=expires,
        revision=hashlib.sha256(_canonical(doc)).hexdigest(),
        scope_warning="all covers every address. Tracking does not establish a port or host pair. Approval expiry does not expire a rule.")


@read_tool
async def preview_ips_suppression(site_id: str, operation: str, gid: int, sid: int,
                                  settings: Settings, rule: dict[str, Any] | None = None) -> dict[str, Any]:
    """Preview create, edit (full replacement) or remove for one signature. Expires in five minutes."""
    site = validate_site_id(site_id)
    if settings.api_type != APIType.LOCAL:
        raise NotImplementedError("Local controller required")
    async with UniFiClient(settings) as client:
        if not client.is_authenticated:
            await client.authenticate()
        doc = _document(await client.get(f"/ea/sites/{site}/get/setting/ips_suppression"))
    change = dict(operation=operation, gid=gid, sid=sid, rule=rule)
    return _preview(settings, site, doc, change, int(time.time())+300)[1]


_KEY = Path("/etc/unifi-ips-operator.pub")
_APPROVAL = Path("/var/lib/unifi-ips-approval")


@write_tool
async def apply_ips_suppression(site_id: str, preview: dict[str, Any], settings: Settings,
                                approval: str = "", confirm: bool | str = False,
                                dry_run: bool | str = False) -> dict[str, Any]:
    """Apply one preview with a detached operator signature. A dry run returns the submitted preview only."""
    import base64
    import fcntl
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    validate_confirmation(confirm, "apply IPS suppression", dry_run)
    if coerce_bool(dry_run):
        return {"dry_run": True, "unverified_preview": preview}
    site = validate_site_id(site_id)
    if settings.api_type != APIType.LOCAL:
        raise NotImplementedError("Local controller required")
    message = _canonical(preview)
    key = Ed25519PublicKey.from_public_bytes(_KEY.read_bytes())
    key.verify(base64.b64decode(approval, validate=True), message)
    digest = hashlib.sha256(message).hexdigest()
    with (_APPROVAL / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        async with UniFiClient(settings.model_copy(update={"max_retries":0})) as client:
            if not client.is_authenticated:
                await client.authenticate()
            path = f"/ea/sites/{site}/get/setting/ips_suppression"
            doc = _document(await client.get(path))
            expires = preview["expires"]
            result, expected = _preview(settings, site, doc, preview["change"], expires)
            if _canonical(expected) != message or not time.time() < expires <= time.time()+300:
                raise ValueError("Stale or mismatched approval. Preview again")
            with (_APPROVAL / digest).open("xb") as receipt:
                receipt.write(b"consumed")
                receipt.flush()
                os.fsync(receipt.fileno())
            try:
                await client.put(f"/ea/sites/{site}/set/setting/ips_suppression", json_data=result)
                observed = _document(await client.get(path))
                if _canonical(observed) != _canonical(result):
                    raise ValueError("Readback mismatch")
            except Exception:
                raise APIError("Outcome uncertain. Inspect current rules before any new preview") from None
    return {"verified": True, "receipt": digest}

_DELEGATION = Path("/etc/unifi-ips-signed-delegation")


def _admin_signed_request(fn, args, kwargs):
    """Allow only a pre-authorized request through the tier gate.

    The handler independently verifies the signature, state, expiry and receipt.
    No positional calls, alternate routes or unsigned dry runs are delegated.
    """
    if fn is not apply_ips_suppression or args or kwargs.get("confirm") is not True:
        return False
    if kwargs.get("dry_run", False) is not False:
        return False
    try:
        import base64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if _DELEGATION.read_bytes() != b"signed-only\n":
            return False
        preview = kwargs["preview"]
        if preview["site"] != kwargs["site_id"] or not time.time() < preview["expires"] <= time.time() + 300:
            return False
        key = Ed25519PublicKey.from_public_bytes(_KEY.read_bytes())
        key.verify(base64.b64decode(kwargs["approval"], validate=True), _canonical(preview))
        return True
    except Exception:
        return False
