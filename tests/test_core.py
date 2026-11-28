#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit tests for configuration-independent core behavior."""
import unittest
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

from adapters.common import CommandRunner, DockerDiscovery
from adapters.ubuntu.adapter import UbuntuAdapter
from adapters.centos.adapter import CentOSAdapter

from core.auth import AuthGuard
from core.request import OperationRequest, RequestError


class FakeClock:
    def __init__(self):
        self.value = 100.0
    def __call__(self):
        return self.value
    def advance(self, seconds):
        self.value += seconds


class FakeConfig:
    password_param = "pas"
    port_param = "port"
    action_param = "act"
    ip_param = "ip"
    container_param = "cntr"
    host_ports = frozenset({22})
    docker_ports = frozenset({443, 8080})


class AuthTests(unittest.TestCase):
    def test_configured_escalation_and_terminal_expiry(self):
        clock = FakeClock()
        guard = AuthGuard((2, 5, 9), clock)
        self.assertEqual(guard.authenticate("peer", "bad", "good"), (False, 2))
        self.assertEqual(guard.authenticate("peer", "bad", "good")[1], 2)  # still locked
        clock.advance(2)
        self.assertEqual(guard.authenticate("peer", "bad", "good"), (False, 5))
        clock.advance(5)
        self.assertEqual(guard.authenticate("peer", "bad", "good"), (False, 9))
        clock.advance(9)
        self.assertEqual(guard.authenticate("peer", "good", "good"), (True, 0))

    def test_success_clears_state(self):
        clock = FakeClock()
        guard = AuthGuard((2, 5), clock)
        guard.authenticate("peer", "bad", "good")
        clock.advance(2)
        self.assertEqual(guard.authenticate("peer", "good", "good"), (True, 0))
        self.assertEqual(guard.authenticate("peer", "bad", "good"), (False, 2))


class RequestTests(unittest.TestCase):
    def test_host_add(self):
        req = OperationRequest.from_query(
            {"port": ["22"], "act": ["add"], "ip": ["192.0.2.10"], "pas": ["x"]}, FakeConfig())
        self.assertEqual((req.action, req.scope, req.port, req.ip), ("add", "host", 22, "192.0.2.10"))

    def test_docker_uses_internal_port_allowlist(self):
        req = OperationRequest.from_query(
            {"port": ["443"], "act": ["add"], "ip": ["2001:db8::1"], "cntr": ["web"], "pas": ["x"]}, FakeConfig())
        self.assertEqual((req.scope, req.container, req.port), ("docker", "web", 443))

    def test_add_requires_ip(self):
        with self.assertRaises(RequestError):
            OperationRequest.from_query({"port": ["22"], "act": ["add"]}, FakeConfig())

    def test_host_and_docker_allowlists_are_separate(self):
        with self.assertRaises(RequestError):
            OperationRequest.from_query(
                {"port": ["443"], "act": ["add"], "ip": ["192.0.2.1"]}, FakeConfig())


class AdapterTests(unittest.TestCase):
    def test_ubuntu_delete_all_preserves_anywhere_rules(self):
        status = """Status: active
     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    192.0.2.10
[ 2] 22/tcp                     ALLOW IN    Anywhere
[ 3] 22                         ALLOW IN    2001:db8::10
"""
        calls = []
        def runner(command, **kwargs):
            calls.append(command)
            output = status if command == ["ufw", "status", "numbered"] else ""
            return subprocess.CompletedProcess(command, 0, output, "")
        cfg = type("Cfg", (), {"command_timeout": 5, "state_file": "/tmp/pim-test-ledger.json"})()
        adapter = UbuntuAdapter(cfg, runner=runner)
        deleted = adapter.delete_all_host(22)
        self.assertEqual(deleted, 2)
        self.assertIn(["ufw", "--force", "delete", "3"], calls)
        self.assertIn(["ufw", "--force", "delete", "1"], calls)
        self.assertNotIn(["ufw", "--force", "delete", "2"], calls)

    def test_docker_discovery_uses_internal_container_port(self):
        payload = [{
            "Id": "abc123", "Name": "/web",
            "NetworkSettings": {
                "Networks": {"bridge": {"IPAddress": "172.17.0.2", "GlobalIPv6Address": ""}},
                "Ports": {"443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"}], "80/tcp": None},
            },
        }]
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
        discovery = DockerDiscovery(CommandRunner(5, runner))
        endpoints = discovery.endpoints("web", 443)
        self.assertEqual(len(endpoints), 1)
        self.assertEqual((endpoints[0].container_port, endpoints[0].address, endpoints[0].protocol),
                         (443, "172.17.0.2", "tcp"))
        with self.assertRaises(Exception):
            discovery.endpoints("web", 80)

    def test_centos_rich_rule_parser_rejects_non_ip_sources(self):
        self.assertEqual(CentOSAdapter._rule_source_port(
            'rule family="ipv4" source address="192.0.2.5" port port="22" protocol="tcp" accept'),
            ("192.0.2.5", 22, "tcp"))
        self.assertEqual(CentOSAdapter._rule_source_port(
            'rule family="ipv4" source address="192.0.2.0/24" port port="22" protocol="tcp" accept'),
            (None, None, None))


class FakeIptablesRunner:
    """Small in-memory iptables model for adapter tests; no host rules touched."""
    def __init__(self, inspect_payload):
        self.inspect_payload = inspect_payload
        self.rules = {("iptables", "DOCKER-USER"): [],
                      ("ip6tables", "DOCKER-USER"): [],
                      ("ip6tables", "INPUT"): []}
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append(list(command))
        binary = command[0]
        if command[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.inspect_payload), "")
        if len(command) >= 3 and command[1] == "-S":
            return subprocess.CompletedProcess(command, 0, "", "")
        if len(command) >= 4 and command[1] in {"-C", "-I", "-D"}:
            operation, chain = command[1], command[2]
            if operation == "-I":
                specification = tuple(command[4:])
                self.rules.setdefault((binary, chain), []).insert(0, specification)
                return subprocess.CompletedProcess(command, 0, "", "")
            specification = tuple(command[3:])
            current = self.rules.setdefault((binary, chain), [])
            if operation == "-C":
                return subprocess.CompletedProcess(command, 0 if specification in current else 1, "", "")
            if operation == "-D":
                try:
                    current.remove(specification)
                    return subprocess.CompletedProcess(command, 0, "", "")
                except ValueError:
                    return subprocess.CompletedProcess(command, 1, "", "missing")
        return subprocess.CompletedProcess(command, 0, "", "")


class UbuntuDockerFirewallTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tempdir = tempfile.TemporaryDirectory()
        self.payload = [{
            "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Name": "/x-ui",
            "NetworkSettings": {
                "Networks": {"bridge": {"IPAddress": "172.17.0.3", "GlobalIPv6Address": ""}},
                "Ports": {"2053/tcp": [
                    {"HostIp": "0.0.0.0", "HostPort": "8080"},
                    {"HostIp": "::", "HostPort": "8080"},
                ]},
            },
        }]
        self.runner = FakeIptablesRunner(self.payload)
        cfg = type("Cfg", (), {"command_timeout": 5,
                               "state_file": str(Path(self.tempdir.name) / "docker-rules.json")})()
        self.adapter = UbuntuAdapter(cfg, runner=self.runner)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_add_then_delete_removes_allow_but_retains_deny_guards(self):
        self.adapter.add_docker("x-ui", 2053, "59.39.212.56")
        ipv4_rules = self.runner.rules[("iptables", "DOCKER-USER")]
        self.assertTrue(any("ACCEPT" in rule for rule in ipv4_rules))
        self.assertTrue(any("DROP" in rule for rule in ipv4_rules))
        self.assertLess(next(i for i, rule in enumerate(ipv4_rules) if "ACCEPT" in rule),
                        next(i for i, rule in enumerate(ipv4_rules) if "DROP" in rule))
        ipv6_input = self.runner.rules[("ip6tables", "INPUT")]
        self.assertTrue(any("DROP" in rule and "8080" in rule for rule in ipv6_input))

        deleted = self.adapter.delete_docker("x-ui", 2053, "59.39.212.56")
        self.assertGreaterEqual(deleted, 1)
        ipv4_rules = self.runner.rules[("iptables", "DOCKER-USER")]
        self.assertFalse(any("ACCEPT" in rule for rule in ipv4_rules))
        self.assertTrue(any("DROP" in rule and "2053" in rule for rule in ipv4_rules))
        self.assertTrue(any("DROP" in rule and "8080" in rule
                            for rule in self.runner.rules[("ip6tables", "INPUT")]))

    def test_add_is_idempotent_and_startup_reconciliation_restores_rules(self):
        self.adapter.add_docker("x-ui", 2053, "59.39.212.56")
        first_count = sum(len(items) for items in self.runner.rules.values())
        self.adapter.add_docker("x-ui", 2053, "59.39.212.56")
        second_count = sum(len(items) for items in self.runner.rules.values())
        self.assertEqual(first_count, second_count)

        # Simulate Docker rebuilding its chains while the durable ledger stays.
        for items in self.runner.rules.values():
            items.clear()
        restored = self.adapter.reconcile_docker_rules()
        self.assertGreater(restored, 0)
        self.assertTrue(any("DROP" in rule for rule in self.runner.rules[("iptables", "DOCKER-USER")]))
        self.assertTrue(any("ACCEPT" in rule for rule in self.runner.rules[("iptables", "DOCKER-USER")]))

    def test_delete_all_with_empty_ledger_still_installs_guard(self):
        self.adapter.delete_all_docker("x-ui", 2053)
        rules = self.runner.rules[("iptables", "DOCKER-USER")]
        self.assertTrue(any("DROP" in rule and "2053" in rule for rule in rules))
        self.assertFalse(any("ACCEPT" in rule for rule in rules))


if __name__ == "__main__":
    unittest.main()
