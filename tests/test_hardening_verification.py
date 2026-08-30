import pytest
import app.services.one_click_harden as service

@pytest.mark.asyncio
async def test_security_defaults_waits_for_graph_convergence(monkeypatch):
    observations=iter([{"isEnabled":True},{"isEnabled":True},{"isEnabled":False}])
    async def fake_req(token,method,path,json=None):
        if method=="PATCH": return {}
        return next(observations)
    async def no_sleep(seconds): return None
    monkeypatch.setattr(service,"req",fake_req)
    monkeypatch.setattr(service.asyncio,"sleep",no_sleep)
    result=await service.set_security_defaults("token",False)
    assert result["isEnabled"] is False
