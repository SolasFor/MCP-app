"""Distinguish routine Cloudflare request cancellation from origin outages."""
from __future__ import annotations

import unittest

from app.core.tunnel_log import TunnelLogDisplayFilter, classify_tunnel_error


class TunnelLogTests(unittest.TestCase):
    def test_individual_cancellation_is_not_classified_as_outage(self):
        examples = [
            '2026-11-23Z ERR error="context canceled" connIndex=1 event=1 '
            'ingressRule=0 originService=http://127.0.0.1:8000',
            '2026-11-23Z ERR failed to serve incoming request '
            'error="failed to proxy HTTP: context canceled"',
        ]
        for line in examples:
            with self.subTest(line=line):
                self.assertEqual(classify_tunnel_error(line), "request_canceled")

    def test_actual_origin_failure_is_a_distinct_error(self):
        examples = [
            'ERR Unable to reach the origin service: dial tcp 127.0.0.1:8000: connect: connection refused',
            'ERR failed to proxy HTTP: dial tcp 127.0.0.1:8000: connect: connection refused',
            'ERR originService=http://127.0.0.1:8000 no route to host',
        ]
        for line in examples:
            with self.subTest(line=line):
                self.assertEqual(classify_tunnel_error(line), "origin_unreachable")

    def test_only_adjacent_matching_eof_wrapper_is_coalesced(self):
        stamp = "2026-12-06T01:02:01Z"
        detail = ("Unable to reach the origin service. The service may be down or it may not be "
                  "responding to traffic from cloudflared: EOF")
        ingress = f'{stamp} ERR error="{detail}" connIndex=0 event=1 ingressRule=0 originService=http://127.0.0.1:8000'
        wrapper = f'{stamp} ERR failed to serve incoming request error="failed to proxy HTTP: {detail}"'
        filt = TunnelLogDisplayFilter()
        self.assertEqual(filt.process(ingress, tunnel_healthy=True, now=0).display_line, ingress)
        paired = filt.process(wrapper, tunnel_healthy=True, now=0.1)
        self.assertTrue(paired.suppress_raw)
        self.assertIsNone(paired.display_line)
        self.assertEqual(paired.persist_level, "ERROR")
        self.assertEqual(filt.process(wrapper, tunnel_healthy=True, now=0.2).display_line, wrapper)
        filt.process(ingress, tunnel_healthy=True, now=1)
        self.assertEqual(filt.process(wrapper, tunnel_healthy=True, now=3).display_line, wrapper)
        filt.process(ingress, tunnel_healthy=True, now=4)
        other = wrapper.replace(stamp, "2026-12-06T01:02:02Z")
        self.assertEqual(filt.process(other, tunnel_healthy=True, now=4.1).display_line, other)
        filt.process(ingress, tunnel_healthy=True, now=5)
        self.assertEqual(filt.process(wrapper, tunnel_healthy=False, now=5.1).display_line, wrapper)
        filt.process(ingress, tunnel_healthy=True, now=6)
        hard = wrapper.replace(": EOF", ": x509 certificate error: EOF")
        self.assertEqual(filt.process(hard, tunnel_healthy=True, now=6.1).display_line, hard)

    def test_registered_tunnels_and_quic_checks_are_not_outages(self):
        for line in (
            "INF Registered tunnel connection connIndex=0 protocol=http2",
            "INF UDP Connectivity FAIL QUIC connection failed",
            "INF TCP Connectivity PASS HTTP/2 connection successful",
            "ERR Failed to initialize DNS local resolver error=i/o timeout",
            "INFO context canceled by a test caller",  # not a proxy failure
        ):
            with self.subTest(line=line):
                self.assertIsNone(classify_tunnel_error(line))


if __name__ == "__main__":
    unittest.main()
