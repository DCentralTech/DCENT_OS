#!/usr/bin/env python3
"""Exercise dashboard-local liveness over actual loopback HTTPS transport."""
from __future__ import annotations

import json
import socket
import unittest
from unittest.mock import patch

import test_dashboard_tls as tls_harness


class DashboardLivenessTests(unittest.TestCase):
    def setUp(self):
        # Reuse the existing isolated TLS/certificate harness, not a firmware
        # service, persistent directory, hardware endpoint or external network.
        self.harness = tls_harness.DashboardTlsTests()
        self.harness.setUp()
        self.addCleanup(self.harness.tearDown)

    def test_health_stays_local_when_backend_returns_404(self):
        def not_found(handler):
            handler.server.calls.append((handler.command, handler.path, dict(handler.headers)))
            handler.send_error(404)

        for family in ("zynq", "amlogic"):
            with self.subTest(family=family), patch.object(tls_harness.Backend, "handle_api", not_found):
                module, backend, port, _, _ = self.harness.servers_for(family)
                status, _, body = self.harness.request(port, "GET", "/api/health")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body), {"status": "alive", "version": module.VERSION})
                self.assertEqual(backend.calls, [])

                # The local exception is exact: ordinary/query API paths still
                # reach the daemon and retain its status and bearer header.
                headers = {"Authorization": "Bearer read-only-fixture"}
                for route in ("/api/status", "/api/health?detail=1"):
                    self.assertEqual(self.harness.request(port, "GET", route, headers=headers)[0], 404)
                    self.assertEqual(backend.calls[-1][1], route)
                    self.assertEqual(backend.calls[-1][2]["Authorization"], headers["Authorization"])

    def test_health_never_tries_unavailable_backend_or_bypasses_other_auth(self):
        for family in ("zynq", "amlogic"):
            with self.subTest(family=family):
                module, _, port, _, _ = self.harness.servers_for(family)
                original = module.DCENTosHandler._proxy_to_dcentrald
                # A bound non-listening socket owns the unavailable port for
                # this test, avoiding a free-port reuse race.
                with socket.socket() as unavailable:
                    unavailable.bind(("127.0.0.1", 0))
                    with patch.object(module, "DCENTRALD_PORT", unavailable.getsockname()[1]), \
                            patch.object(module.DCENTosHandler, "_proxy_to_dcentrald",
                                         autospec=True, side_effect=original) as proxy:
                        status, _, body = self.harness.request(port, "GET", "/api/health")
                        self.assertEqual(status, 200)
                        self.assertEqual(json.loads(body)["status"], "alive")
                        proxy.assert_not_called()
                # The existing backend fixture denies unauthenticated private
                # reads; moving health must not make other routes local/open.
                self.assertEqual(self.harness.request(port, "GET", "/api/private")[0], 401)


if __name__ == "__main__":
    unittest.main()
