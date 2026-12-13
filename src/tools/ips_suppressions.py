"""Read local gateway signature suppressions."""

from typing import Any

from ..api.client import UniFiClient
from ..config import APIType, Settings
from ..utils import APIError, validate_site_id
from ..utils.tool_kind import read_tool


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
    result = []
    for rule in rows[0]["alerts"]:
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
