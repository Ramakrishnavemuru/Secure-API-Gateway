import re
from urllib.parse import urlparse
import httpx

APPROVED_BASE = "http://127.0.0.1:5001"
PATH = re.compile(r"^/api/v1/(?:auth/(?:login|logout)|users/(?:me|[1-4])|(?:accounts|orders|documents)/(?:101|102|201|202|301|302)|admin/users|lab/rate-limit-demo|security/(?:status|testing/(?:runs|findings))|vulnerable/(?:users/[1-4]|(?:accounts|orders|documents)/(?:101|102|201|202|301|302)|admin/users|rate-limit-demo))$")


def validate_base_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost") or parsed.port != 5001 or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the project's localhost lab at port 5001 is allowed")
    return APPROVED_BASE


class LocalLabClient:
    def __init__(self, base_url=APPROVED_BASE, app=None):
        self.base_url = validate_base_url(base_url)
        transport = httpx.WSGITransport(app=app) if app is not None else None
        self.client = httpx.Client(base_url=self.base_url, transport=transport, follow_redirects=False, timeout=5, trust_env=False)

    def request(self, method, path, *, token=None, json=None):
        if method not in ("GET", "POST") or not PATH.fullmatch(path):
            raise ValueError("Request is outside the fixed local lab endpoint allowlist")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.client.request(method, path, headers=headers, json=json)

    def login(self, name, fixtures):
        user = fixtures[name]
        response = self.request("POST", "/api/v1/auth/login", json={"username": user["username"], "password": user["password"]})
        response.raise_for_status()
        return response.json()["data"]["access_token"]

    def close(self):
        self.client.close()
