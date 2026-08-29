import httpx

GRAPH = "https://graph.microsoft.com/v1.0"

class GraphClient:
    def __init__(self, token: str): self.token = token
    async def request(self, method, path, **kwargs):
        url = path if path.startswith("http") else f"{GRAPH}{path}"
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {self.token}"
        headers.setdefault("Content-Type", "application/json")
        async with httpx.AsyncClient(timeout=45) as c:
            r = await c.request(method, url, headers=headers, **kwargs)
            r.raise_for_status()
            return {} if r.status_code == 204 else r.json()
    async def get(self, path): return await self.request("GET", path)
    async def post(self, path, body): return await self.request("POST", path, json=body)
    async def patch(self, path, body): return await self.request("PATCH", path, json=body)
    async def delete(self, path): return await self.request("DELETE", path)
