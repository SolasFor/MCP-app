"""No network, provider CLIs or accounts. Local readiness alone is never a grant."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch


class TestPassiveAgents(unittest.TestCase):
    def test_opencode_binary_is_not_a_codex_client(self):
        from backend.agent_adapters import describe_agent_integrations

        with (
            patch("shutil.which", side_effect=lambda name: "fixture" if name == "opencode" else None),
            patch("backend.agent_adapters.probe_antigravity_conversation_env", return_value=False),
        ):
            self.assertFalse(describe_agent_integrations()["codex"]["cli_detected"])

    def test_codex_and_hook_detection_never_authorize_acp(self):
        from backend.agent_adapters import describe_agent_integrations

        with (
            patch("shutil.which", return_value="fixture"),
            patch("backend.agent_adapters.probe_antigravity_conversation_env", return_value=False),
        ):
            listing = describe_agent_integrations(configured_agents={"codex"}, connected_agents={"codex"})
        codex = listing["codex"]
        self.assertTrue(codex["cli_detected"])
        self.assertEqual(codex["readiness_state"], "connected")
        self.assertEqual(codex["capabilities"]["turn_complete_notify_hook"], "available")
        self.assertEqual(codex["capabilities"]["acp_stdio_sessions"], "unavailable")
        self.assertEqual(codex["feature_states"]["acp_stdio_sessions"], "unsupported")
        self.assertNotEqual(listing["antigravity"]["capabilities"]["acp_stdio_sessions"], "available")

    def test_snapshot_source_scope_age_and_no_history(self):
        from backend.agent_readiness import AgentFacts

        facts = AgentFacts()
        probe = {"agent": "opencode", "detected": True, "connected": True, "authorized": None,
                 "supported": True, "verified": True, "mock": False, "prompt": "NEVER-RETAIN",
                 "session_id": "never", "project": "fixture-private", "token": "forbidden"}
        facts.replace([probe], generation=4, now=2.0)
        row = facts.read(generation=4, now=3.0)["opencode"]
        self.assertEqual(row.states, ("yes", "yes", "unknown", "yes", "yes"))
        self.assertEqual(row.age, 1)
        for text in ("NEVER-RETAIN", "never", "fixture-private", "forbidden"):
            self.assertNotIn(text, repr(vars(facts)))
        self.assertEqual(facts.read(generation=5, now=3.0)["opencode"].states, ("unknown",) * 5)
        self.assertEqual(facts.read(generation=4, now=30.0)["opencode"].states[-1], "stale")
        self.assertEqual(facts.read(generation=4, now=1.0)["opencode"].states, ("unknown",) * 5)
        facts.replace([], generation=4, now=33.0)
        self.assertEqual(facts.read(generation=4, now=33.0)["opencode"].states, ("unknown",) * 5)

    def test_false_claims_fail_closed(self):
        from backend.agent_readiness import AgentFacts

        facts = AgentFacts()
        data = {"agent": "opencode", "detected": True, "connected": True, "authorized": True,
                "supported": True, "verified": True, "mock": False}
        for override in ({"mock": True}, {"mock": 0}, {"mock": None}, {"connected": False},
                         {"verified": 1}, {"supported": "yes"}, {"verified": "true"}):
            facts.replace([{**data, **override}], generation=7, now=0.0)
            self.assertNotEqual(facts.read(generation=7, now=1.0)["opencode"].states[-1], "yes")
        facts.replace([data, data], generation=7, now=1.0)
        self.assertEqual(facts.read(generation=7, now=2.0)["opencode"].states, ("unknown",) * 5)
        facts.replace([{**data, "agent": "codex"}], generation=7, now=4.0)
        self.assertEqual(facts.read(generation=7, now=5.0)["codex"].states[-2:], ("no", "unknown"))

    def test_local_hook_is_only_detection_and_keeps_original_age(self):
        from backend.agent_readiness import AgentFacts

        facts = AgentFacts()
        events = [{"agent_name": "Codex", "observed_at": 100.0,
                   "session_id": "PRIVATE_ID", "last_event": "PRIVATE_TEXT"}]
        facts.observe_hooks(events, generation=2, now=1.0, wall=100.0)
        row = facts.read(generation=2, now=2.0)["codex"]
        self.assertEqual(row.states, ("yes", "unknown", "unknown", "no", "unknown"))
        self.assertEqual(row.source, "hook")
        self.assertNotIn("PRIVATE", repr(vars(facts)))
        facts.observe_hooks(events, generation=2, now=17.0, wall=116.0)
        self.assertEqual(facts.read(generation=2, now=18.0)["codex"].states[0], "stale")
        self.assertEqual(facts.read(generation=3, now=18.0)["codex"].states[0], "unknown")
        for bad in (None, False, 0, [], {}, "OpenCode"):
            facts.observe_hooks([None, [], {"agent_name": bad, "observed_at": 99.0}],
                                generation=2, now=7.0, wall=100.0)
            self.assertTrue(all(row.states[0] == "unknown" for row in facts.read(generation=2, now=8.0).values()))
        for stamp in (True, "100", float("nan"), float("inf"), 200.0, -1):
            events[0]["observed_at"] = stamp
            facts.observe_hooks(events, generation=2, now=7.0, wall=100.0)
            self.assertEqual(facts.read(generation=2, now=8.0)["codex"].states[0], "unknown")

    def test_settings_label_does_not_probe_or_load_extensions(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from types import SimpleNamespace

        from PyQt6.QtWidgets import QApplication, QLabel, QPushButton

        from app.ui.pages.settings_page import SettingsPage
        from backend.agent_readiness import AgentFacts

        app = QApplication.instance() or QApplication([])
        facts = AgentFacts()
        details = QPushButton()
        details.setCheckable(True)
        details.setChecked(True)
        page = SimpleNamespace(island_agents_summary=QLabel(), agent_facts_details=details,
                               _ext_manager=SimpleNamespace(passive_agent_facts=lambda: facts.read(generation=0)))
        with patch("shutil.which", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError):
            SettingsPage._refresh_agent_adapters_summary(page)
        for name in ("Codex", "OpenCode", "Claude Code", "Antigravity"):
            self.assertIn(name, page.island_agents_summary.text())
        self.assertNotIn("OK:", page.island_agents_summary.text())
        self.assertTrue(app)


class TestOwnerObservationOrdering(unittest.TestCase):
    """No extension package, subprocess, or real user state is needed."""

    contract = "workspace_agent_provider"
    name = "fixture_agent"

    def setUp(self):
        from backend.extensions.manager import ExtensionManager
        from backend.extensions.models import ExtensionManifest, InstalledExtension
        from backend.extensions.store import ExtensionStore

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        manifest = ExtensionManifest(
            self.name, "Observation fixture", "1.0.0", "1.6", "main.py",
            service_providers=({"contract": self.contract, "passive_snapshot": 1},),
        )
        ext = InstalledExtension(
            manifest=manifest, enabled=True, package_sha256="a" * 64, approved_service_providers=(self.contract,),
        )
        store = Mock(spec=ExtensionStore)
        store.load_all.return_value = {self.name: ext}
        store.get.return_value = ext
        store.lock.side_effect = nullcontext
        store.revoked_keys.return_value = {}
        store.last_load_error = store.last_keys_error = ""
        store.base_dir = root / "empty"
        store.registry_path = root / "empty" / "registry"
        store.trust_path = root / "empty" / "trust"
        store.collect_secret_values.return_value = []
        self.ui = ExtensionManager(store=store, catalog_dir=root / "catalog")
        self.addCleanup(self.ui.shutdown_all)
        self.ui.providers.sync([ext])
        self.generation = self.ui.providers.approval_generation(self.contract)
        self.host = Mock(restarts=0)
        self.host.is_alive.return_value = True
        self.ui._hosts[self.name] = self.host
        self.addCleanup(self.ui._hosts.clear)
        echo = {"extension_id": self.name, "version": manifest.version, "api_version": manifest.api_version}
        self.ui._remember_snapshot_host(ext, self.host, echo, self.generation)
        self.ui.observe_agent_hooks([{"agent_name": "Codex", "observed_at": time.time()}])
        self.positive = {
            "available": True, "source": self.name, "passive_snapshot": 1,
            "agents": [{"id": "opencode", "readiness": "ready"}],
            "observations": [{"agent": "opencode", "mock": False, "detected": True,
                              "connected": True, "supported": True, "verified": True}],
        }
        self.empty = {**self.positive, "agents": [], "observations": []}
        self.warm()

    def read(self, op="describe_capabilities"):
        return self.ui.call_service_provider(
            self.contract, op, {}, expected_provider_id=self.name, expected_provider_generation=self.generation,
        )

    def check_facts(self, verified):
        rows = self.ui.passive_agent_facts()
        self.assertEqual(rows["opencode"].states[-1], verified)
        self.assertEqual(rows["codex"].states, ("yes", "unknown", "unknown", "no", "unknown"))

    def warm(self):
        self.host.request.side_effect = None
        self.host.request.return_value = self.positive
        self.assertIs(self.read()["available"], True)
        self.check_facts("yes")

    def test_transport_and_invalid_payload_immediately_drop_only_owner_confirmation(self):
        for op, key in (("describe_capabilities", "agents"), ("list_sessions", "sessions")):
            for error in (TimeoutError, ConnectionError, ValueError, None):
                with self.subTest(op=op, error=error):
                    self.warm()
                    if error:
                        self.host.request.side_effect = error("SENSITIVE_FIXTURE")
                    else:
                        self.host.request.return_value = {**self.positive, key: "invalid"}
                    reply = self.read(op)
                    self.assertIsNot(reply.get("available"), True)
                    self.assertNotIn("SENSITIVE_FIXTURE", repr(reply))
                    self.assertIs(reply.get("snapshot_unavailable"), True)
                    self.check_facts("unknown")

    def test_restart_before_reply_cannot_leave_cached_confirmation(self):
        def restart(*_args, **_kwargs):
            self.host.restarts += 1
            return self.positive

        self.host.request.side_effect = restart
        self.assertIsNot(self.read().get("available"), True)
        self.check_facts("unknown")

    def test_latest_request_wins_even_within_one_grant_and_no_lock_during_rpc(self):
        for op, old, new, expected in (
            ("describe_capabilities", self.positive, self.empty, "unknown"),
            ("describe_capabilities", self.empty, self.positive, "yes"),
            ("describe_capabilities", TimeoutError(), self.positive, "yes"),
            ("list_sessions", ValueError(), self.positive, "yes"),
            ("list_sessions", {**self.positive, "available": False}, self.positive, "yes"),
        ):
            with self.subTest(op=op, expected=expected):
                entered, release = threading.Event(), threading.Event()

                def late(*_args, _old=old, _entered=entered, _release=release, **_kwargs):
                    _entered.set()
                    _release.wait(3)
                    if isinstance(_old, Exception):
                        raise _old
                    return _old

                with ThreadPoolExecutor(max_workers=1) as pool:
                    self.host.request.side_effect = late
                    future = pool.submit(self.read, op)
                    try:
                        self.assertTrue(entered.wait(2))
                        self.host.request.side_effect = None
                        self.host.request.return_value = new
                        self.assertIs(self.read()["available"], True)
                        self.assertFalse(future.done(), "the newer observation blocked on the older RPC")
                        self.check_facts(expected)
                    finally:
                        release.set()
                    result = future.result(timeout=2)
                    self.assertIsNot(result.get("available"), True)
                    self.check_facts(expected)
