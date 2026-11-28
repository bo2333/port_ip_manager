#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ubuntu 22.04/24.04/26.04+ firewall adapter.

Host rules are managed with UFW. Docker rules are UFW routed rules targeted at
container addresses. ufw-docker is required as the Docker/UFW integration layer,
but its upstream `allow` command is deliberately NOT used here: upstream allow
creates a from-any rule, which would defeat a source-IP allowlist.
"""
from __future__ import annotations

import ipaddress
import re
import json

from adapters.common import CommandRunner, DockerDiscovery, DockerRuleLedger, FirewallError


_RULE = re.compile(r"^\[\s*(\d+)\]\s+(\S+)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\s+(.+?)\s*$", re.I)


class UbuntuAdapter:
    def __init__(self, config, runner=None):
        self.config = config
        self.commands = CommandRunner(config.command_timeout, runner) if runner else CommandRunner(config.command_timeout)
        self.docker = DockerDiscovery(self.commands)
        self.ledger = DockerRuleLedger(config.state_file)

    def _ufw(self, args: list[str]) -> str:
        return self.commands.run(["ufw", *args])

    @staticmethod
    def _validate_source(source: str) -> str:
        return str(ipaddress.ip_address(source))

    def add_host(self, port: int, source: str) -> str:
        source = self._validate_source(source)
        return self._ufw(["allow", "from", source, "to", "any", "port", str(port)])

    @staticmethod
    def _is_ip_source(source: str) -> bool:
        try:
            ipaddress.ip_address(re.sub(r"\s+\(v6\)$", "", source, flags=re.I))
            return True
        except ValueError:
            return False

    @staticmethod
    def _destination_port(destination: str) -> int | None:
        token = re.sub(r"\s+\(v6\)$", "", destination.strip(), flags=re.I)
        match = re.fullmatch(r"(\d+)(?:/(?:tcp|udp))?", token, re.I)
        return int(match.group(1)) if match else None

    def _host_matches(self, port: int, source: str | None) -> list[int]:
        output = self._ufw(["status", "numbered"])
        matches: list[int] = []
        for line in output.splitlines():
            match = _RULE.match(line.strip())
            if not match:
                continue
            number, destination, action, direction, from_value = match.groups()
            if direction.upper() != "IN" or action.upper() != "ALLOW":
                continue
            if self._destination_port(destination) != port:
                continue
            candidate = re.sub(r"\s+\(v6\)$", "", from_value.strip(), flags=re.I)
            if not self._is_ip_source(candidate):
                # Preserve Anywhere, Anywhere (v6), and all non-IP source rules.
                continue
            if source is None or candidate == source:
                matches.append(int(number))
        return matches

    def _delete_host(self, port: int, source: str | None) -> int:
        matches = self._host_matches(port, source)
        deleted = 0
        for number in sorted(matches, reverse=True):
            self._ufw(["--force", "delete", str(number)])
            deleted += 1
        return deleted

    def delete_host(self, port: int, source: str) -> int:
        return self._delete_host(port, self._validate_source(source))

    def delete_all_host(self, port: int) -> int:
        return self._delete_host(port, None)

    def _docker_add_rule(self, endpoint, source: str) -> list[str]:
        comment = f"port-ip-manager:{endpoint.container_id[:12]}:{endpoint.container_port}:{endpoint.protocol}"
        args = ["route", "allow", "proto", endpoint.protocol, "from", source,
                "to", endpoint.address, "port", str(endpoint.container_port), "comment", comment]
        self._ufw(args)
        return args

    def add_docker(self, container: str, port: int, source: str) -> str:
        source = self._validate_source(source)
        # The check verifies that ufw-docker's forwarding integration is present.
        # Do not call `ufw-docker allow`: upstream creates a from-any rule.
        self.commands.run(["ufw-docker", "check"])
        endpoints = self.docker.endpoints(container, port)
        added = 0
        for endpoint in endpoints:
            args = self._docker_add_rule(endpoint, source)
            self.ledger.add({"container_id": endpoint.container_id, "container": endpoint.container_name,
                             "port": port, "protocol": endpoint.protocol, "source": source,
                             "destination": endpoint.address, "delete_args": ["route", "delete", *args[1:]]})
            added += 1
        return f"created {added} source-restricted routed rule(s); container port={port}"

    def _delete_docker(self, container: str, port: int, source: str | None) -> int:
        # Inspect current container identity. The ledger also preserves previous
        # container IPs, so recreated containers do not leave stale rules behind.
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
            self._ufw(record["delete_args"])
            deleted += 1
        # If the container was just recreated and the stored container ID is no
        # longer addressable by its name, no unsafe broad rule deletion is done.
        return deleted

    def delete_docker(self, container: str, port: int, source: str) -> int:
        return self._delete_docker(container, port, self._validate_source(source))

    def delete_all_docker(self, container: str, port: int) -> int:
        return self._delete_docker(container, port, None)
