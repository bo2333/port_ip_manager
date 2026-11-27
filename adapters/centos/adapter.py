#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CentOS 9/10 adapter: firewalld host rules and DOCKER-USER container rules.

Host rules are rich rules in the current default firewalld zone. Docker rules
are narrowly scoped entries in Docker's DOCKER-USER chain. The adapter refuses
Docker changes if that chain is unavailable rather than silently changing
unrelated firewalld or Docker policy.
"""
from __future__ import annotations

import ipaddress
import json
import re

from adapters.common import CommandRunner, DockerDiscovery, DockerRuleLedger, FirewallError


class CentOSAdapter:
    def __init__(self, config, runner=None):
        self.config = config
        self.commands = CommandRunner(config.command_timeout, runner) if runner else CommandRunner(config.command_timeout)
        self.docker = DockerDiscovery(self.commands)
        self.ledger = DockerRuleLedger(config.state_file)

    def _firewall(self, args: list[str]) -> str:
        return self.commands.run(["firewall-cmd", *args])

    @staticmethod
    def _family(source: str) -> str:
        return "ipv6" if ipaddress.ip_address(source).version == 6 else "ipv4"

    @staticmethod
    def _rich_rule(source: str, port: int, protocol: str) -> str:
        family = CentOSAdapter._family(source)
        return (f'rule family="{family}" source address="{source}" '
                f'port port="{port}" protocol="{protocol}" accept')

    def _zone_args(self) -> list[str]:
        zone = self._firewall(["--get-default-zone"]).strip()
        if not zone:
            raise FirewallError("firewalld did not return a default zone")
        return [f"--zone={zone}"]

    def add_host(self, port: int, source: str) -> str:
        source = str(ipaddress.ip_address(source))
        zone = self._zone_args()
        changed = 0
        for protocol in ("tcp", "udp"):
            rule = self._rich_rule(source, port, protocol)
            # Query runtime and permanent configuration independently. A rule
            # that exists only at runtime must still be persisted for reboot.
            for permanent in (True, False):
                prefix = ["--permanent"] if permanent else []
                probe = self.commands.runner(
                    ["firewall-cmd", *prefix, *zone, f"--query-rich-rule={rule}"],
                    check=False, capture_output=True, text=True,
                    timeout=self.config.command_timeout,
                )
                if probe.returncode != 0:
                    self._firewall([*prefix, *zone, f"--add-rich-rule={rule}"])
                    changed += 1
        return f"ensured {changed} firewalld rich rule(s)"

    def _list_rich_rules(self) -> list[str]:
        return [line.strip() for line in self._firewall([*self._zone_args(), "--list-rich-rules"]).splitlines() if line.strip()]

    @staticmethod
    def _rule_source_port(rule: str) -> tuple[str | None, int | None, str | None]:
        source_match = re.search(r'\bsource address="([^"]+)"', rule)
        port_match = re.search(r'\bport port="(\d+)" protocol="(tcp|udp)"', rule)
        if not source_match or not port_match or not rule.endswith(" accept"):
            return None, None, None
        source = source_match.group(1)
        try:
            ipaddress.ip_address(source)
        except ValueError:
            return None, None, None
        return source, int(port_match.group(1)), port_match.group(2)

    def _delete_host(self, port: int, source: str | None) -> int:
        zone = self._zone_args()
        runtime_rules = self._list_rich_rules()
        permanent_rules = [line.strip() for line in self._firewall(
            ["--permanent", *zone, "--list-rich-rules"]
        ).splitlines() if line.strip()]
        rules = list(dict.fromkeys(runtime_rules + permanent_rules))
        deleted = 0
        for rule in rules:
            candidate, candidate_port, _protocol = self._rule_source_port(rule)
            if candidate is None or candidate_port != port or (source is not None and candidate != source):
                continue
            # Delete only the exact source-IP rich rule discovered in this zone.
            self.commands.run(["firewall-cmd", "--permanent", *zone,
                               f"--remove-rich-rule={rule}"], check=False)
            self.commands.run(["firewall-cmd", *zone, f"--remove-rich-rule={rule}"], check=False)
            deleted += 1
        return deleted

    def delete_host(self, port: int, source: str) -> int:
        return self._delete_host(port, str(ipaddress.ip_address(source)))

    def delete_all_host(self, port: int) -> int:
        return self._delete_host(port, None)

    @staticmethod
    def _iptables_binary(address: str) -> str:
        return "ip6tables" if ipaddress.ip_address(address).version == 6 else "iptables"

    def _docker_rule(self, endpoint, source: str, action: str) -> list[str]:
        binary = self._iptables_binary(endpoint.address)
        return [binary, action, "DOCKER-USER", "-s", source, "-d", endpoint.address,
                "-p", endpoint.protocol, "--dport", str(endpoint.container_port),
                "-m", "comment", "--comment", "port-ip-manager", "-j", "ACCEPT"]

    def add_docker(self, container: str, port: int, source: str) -> str:
        source = str(ipaddress.ip_address(source))
        endpoints = self.docker.endpoints(container, port)
        added = 0
        for endpoint in endpoints:
            binary = self._iptables_binary(endpoint.address)
            # Require Docker's managed forwarding chain; never create it ourselves.
            self.commands.run([binary, "-S", "DOCKER-USER"])
            probe = self.commands.runner(self._docker_rule(endpoint, source, "-C"),
                                         check=False, capture_output=True, text=True,
                                         timeout=self.config.command_timeout)
            if probe.returncode != 0:
                insert_rule = self._docker_rule(endpoint, source, "-I")
                self.commands.run(insert_rule[:3] + ["1"] + insert_rule[3:])
            self.ledger.add({"container_id": endpoint.container_id, "container": endpoint.container_name,
                             "port": port, "protocol": endpoint.protocol, "source": source,
                             "destination": endpoint.address,
                             "delete_args": self._docker_rule(endpoint, source, "-D")})
            added += 1
        return f"ensured {added} DOCKER-USER source rule(s); container port={port}"

    def _delete_docker(self, container: str, port: int, source: str | None) -> int:
        # A container may have been removed after its rules were created. In
        # that case, fall back to the exact configured container name stored in
        # the ledger so stale rules can still be removed safely.
        container_id = ""
        container_name = container
        try:
            raw = self.commands.run(["docker", "inspect", container])
            item = json.loads(raw)[0]
            container_id = str(item["Id"])
            container_name = str(item.get("Name", "")).lstrip("/") or container
        except (FirewallError, ValueError, KeyError, TypeError, IndexError):
            pass
        records = self.ledger.take(container_id, port, source, container_name)
        deleted = 0
        for record in records:
            self.commands.run(record["delete_args"], check=False)
            deleted += 1
        return deleted

    def delete_docker(self, container: str, port: int, source: str) -> int:
        return self._delete_docker(container, port, str(ipaddress.ip_address(source)))

    def delete_all_docker(self, container: str, port: int) -> int:
        return self._delete_docker(container, port, None)
