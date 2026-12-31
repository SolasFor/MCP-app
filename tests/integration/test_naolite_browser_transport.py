"""Browser transport interoperability, entirely in memory with disposable profiles."""

import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from starlette.testclient import TestClient

from tests.fixtures.n07a_environment import isolated_server

ORIGIN = "https://naolite.com"
PUBLIC = "https://service.example.test"
META = "/.well-known/oauth-authorization-server"
PREFLIGHT = {"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
             "Access-Control-Request-Headers": "authorization,content-type,mcp-protocol-version"}


@contextmanager
def client_for(origin=ORIGIN, endpoint=PUBLIC + "/mcp"):
    with tempfile.TemporaryDirectory() as tmp:
        with isolated_server(
            Path(tmp), MCP_PUBLIC_URL=endpoint, MCP_ALLOWED_ORIGINS=origin,
            MCP_ENABLE_OAUTH="1", MCP_SECRET_TOKEN="isolated-test-only",
        ) as server:
            client = TestClient(server.build_app(), base_url=PUBLIC)
            try:
                yield client
            finally:
                client.close()


class BrowserTransportTests(unittest.TestCase):
    def test_preflight_succeeds_but_actual_requests_still_require_a_token(self):
        with client_for() as client:
            response = client.options("/mcp", headers=PREFLIGHT)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["access-control-allow-origin"], ORIGIN)
            self.assertNotIn("access-control-allow-credentials", response.headers)
            for method in ("GET", "POST"):
                with self.subTest(method=method):
                    response = client.request(method, "/mcp", headers={"Origin": ORIGIN})
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(response.headers["access-control-allow-origin"], ORIGIN)
                    self.assertIn("www-authenticate", response.headers["access-control-expose-headers"].lower())
                    self.assertTrue(response.headers["www-authenticate"].lower().startswith("bearer"))
            self.assertEqual(client.get("/health").status_code, 200)

    def test_metadata_adds_only_public_auth_method_for_the_approved_browser(self):
        with client_for() as client:
            native = client.get(META)
            self.assertEqual(native.status_code, 200)
            approved = client.get(META, headers={"Origin": ORIGIN})
            self.assertEqual(approved.status_code, 200)
            before, after = native.json(), approved.json()
            methods = before.get("token_endpoint_auth_methods_supported", [])
            expected = {**before, "token_endpoint_auth_methods_supported": list(dict.fromkeys([*methods, "none"]))}
            self.assertEqual(after, expected)
            self.assertEqual(approved.headers["access-control-allow-origin"], ORIGIN)
            self.assertIn("S256", after["code_challenge_methods_supported"])
            self.assertEqual(approved.headers["cache-control"], "no-store")
            self.assertIn("origin", approved.headers.get("vary", "").lower())
            for headers in ({"Origin": "https://other.example.test"},
                            {"Origin": ORIGIN, "Host": "other.example.test"}):
                self.assertEqual(client.get(META, headers=headers).content, native.content)
            self.assertEqual(before["issuer"].rstrip("/"), PUBLIC)

    def test_cors_is_scoped_to_the_origin_host_and_transport(self):
        with client_for() as client:
            response = client.options("/mcp", headers={**PREFLIGHT, "Host": "service.example.test:443"})
            self.assertEqual(response.headers.get("access-control-allow-origin"), ORIGIN)
            for path, headers in (
                ("/mcp", {**PREFLIGHT, "Host": "other.example.test"}),
                ("/mcp", {**PREFLIGHT, "Origin": "https://other.example.test"}),
                ("/health", PREFLIGHT),
            ):
                with self.subTest(path=path, headers=headers):
                    self.assertNotEqual(client.options(path, headers=headers).headers.get("access-control-allow-origin"), ORIGIN)

    def test_no_opt_in_no_transport_override(self):
        with client_for(origin="") as client:
            self.assertNotEqual(client.options("/mcp", headers=PREFLIGHT).status_code, 200)
            self.assertEqual(client.get(META, headers={"Origin": ORIGIN}).content, client.get(META).content)
