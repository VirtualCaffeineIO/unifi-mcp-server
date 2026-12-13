import pytest
from src.tools.ips_suppressions import _plan

def test_no_duplicate():
    rule = dict(gid=1,id=7,type="all",category="example")
    with pytest.raises(ValueError):
        _plan({"alerts":[rule]}, "create", 1, 7, rule)
import base64
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.tools import ips_suppressions as ips


@pytest.mark.parametrize("operation", ["create","edit","remove"])
async def test_signed(operation, monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    pub = tmp_path/"pub"
    pub.write_bytes(key.public_key().public_bytes_raw())
    monkeypatch.setattr(ips,"_KEY",pub)
    monkeypatch.setattr(ips,"_APPROVAL",tmp_path)
    if sys.platform=="win32":
        monkeypatch.setitem(sys.modules,"fcntl",Mock(LOCK_EX=1,LOCK_NB=2))
    settings=Mock(api_type=ips.APIType.LOCAL,local_host="example.invalid",local_port=443)
    client=AsyncMock()
    client.__aenter__.return_value=client
    client.__aexit__.return_value=False
    monkeypatch.setattr(ips,"UniFiClient",lambda s:client)
    old=dict(gid=1,id=7,type="all",category="example")
    other=dict(old,id=8)
    doc=dict(key="ips_suppression",alerts=[other] if operation=="create" else [other,old],whitelist=["keep"])
    client.get.return_value=[doc]
    rule=dict(category="example",type="track",tracking=[dict(mode="ip",value="192.0.2.1",direction="src")])
    preview=await ips.preview_ips_suppression("default",operation,1,7,settings,None if operation=="remove" else rule)
    sig=base64.b64encode(key.sign(ips._canonical(preview))).decode()
    async def apply():
        return await ips.apply_ips_suppression("default",preview,settings,sig,confirm=True)
    doc["unexpected"]=True
    with pytest.raises(ValueError):await apply()
    doc.pop("unexpected")
    with pytest.raises(Exception):await ips.apply_ips_suppression("default",preview,settings,"bad",confirm=True)
    with pytest.raises(Exception):await ips.apply_ips_suppression("default",preview,settings,sig)
    with monkeypatch.context() as ctx:
        ctx.setattr(ips,"time",SimpleNamespace(time=lambda:preview["expires"]+1))
        with pytest.raises(ValueError):await apply()
    client.put.assert_not_called()
    expected=ips._plan(doc,**preview["change"])[0]
    client.get.side_effect=[[doc],[expected],[doc]]
    assert (await apply())["verified"]
    with pytest.raises(FileExistsError):await apply()
    client.put.assert_awaited_once()
    sent=client.put.await_args.kwargs["json_data"]
    assert sent["alerts"][0]==other and sent["whitelist"]==["keep"]


@pytest.mark.parametrize("route", ["api/s/default/set/setting/ips_suppression",
    "api/s/default/rest/setting/record", "api/s/default/set/setting/IPS_SUPPRESSION",
    "api/s/default/set/setting/%69ps_suppression"])
def test_no_raw_suppression_route(route):
    from src.tools.connector import _validate_connector_params
    from src.utils.exceptions import ValidationError
    with pytest.raises((ValueError, ValidationError)):
        _validate_connector_params("example", route)
