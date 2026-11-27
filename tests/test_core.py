#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit tests for configuration-independent core behavior."""
import unittest
import json
import subprocess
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


if __name__ == "__main__":
    unittest.main()
