from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.config import APIType
from src.tools.ips_suppressions import list_ips_suppressions
from src.utils.exceptions import APIError


async def read(response):
    with patch("src.tools.ips_suppressions.UniFiClient") as factory:
        client = AsyncMock()
        factory.return_value = client
        client.__aenter__.return_value = client
        client.__aexit__.return_value = False
        client.get.return_value = response
        result = await list_ips_suppressions("default", Mock(api_type=APIType.LOCAL))
        client.get.assert_awaited_once_with("/ea/sites/default/get/setting/ips_suppression")
        client.put.assert_not_called()
        return result


async def test_scoped_and_global():
    scope = dict(mode="ip", value="192.0.2.4", direction="src")
    rules = [dict(id=42, type="track", tracking=[scope]), dict(id=43, type="all")]
    row = dict(key="ips_suppression", alerts=rules, whitelist=["hidden"])
    result = await read({"data": [{"key": "ips"}, row]})
    assert result == rules
    assert "hidden" not in str(result)


@pytest.mark.parametrize("response", [[], {}, [None], [{"key":"ips_suppression"}],
                                      [{"key":"ips_suppression","alerts":[{}]}],
                                      {"meta":{"rc":"error"},"data":[]}])
async def test_invalid(response):
    with pytest.raises(APIError):
        await read(response)


async def test_empty():
    assert await read([dict(key="ips_suppression", alerts=[])]) == []


async def test_cloud():
    with pytest.raises(NotImplementedError):
        await list_ips_suppressions("default", Mock(api_type=APIType.CLOUD_EA))
