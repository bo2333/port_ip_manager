#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ubuntu 22.04/24.04/26.04+ firewall adapter.

Host rules are managed with UFW. Docker-published container ports are managed
through Docker's DOCKER-USER forwarding hook, not UFW routed rules.

For every managed container address/protocol/port pair this adapter installs:
  1. a source-specific ACCEPT rule;
  2. a destination-specific DROP guard immediately behind the allowed sources.

The guard is deliberately retained when an IP is deleted (including delete-all),
so removing the last allow entry closes the managed container port instead of
falling through to Docker's broad ACCEPT rule. Rules are narrowly scoped to the
container address, internal port and protocol. Existing unrelated rules and
chains are never flushed, recreated, or globally reordered.

Docker may expose an IPv6 host binding through docker-proxy even when the
container itself has no IPv6 address. Such traffic can bypass DOCKER-USER because
it terminates on a host socket first. For those bindings, an equivalent source
ACCEPT + host-port DROP guard is installed at the IPv6 INPUT hook. This prevents
an IPv6 published port from bypassing the source allowlist.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading

from adapters.common import CommandRunner, DockerDiscovery, DockerRuleLedger, FirewallError


_RULE = re.compile(r"^\[\s*(\d+)\]\s+(\S+)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\s+(.+?)\s*$", re.I)


class UbuntuAdapter:
    def __init__(self, config, runner=None):
        self.config = config
        self.commands = CommandRunner(config.command_timeout, runner) if runner else CommandRunner(config.command_timeout)
        self.docker = DockerDiscovery(self.commands)
        self.ledger = DockerRuleLedger(config.state_file)
        # Serialize firewall + ledger transactions across HTTP worker threads.
        self._docker_lock = threading.RLock()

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

    # ------------------------------------------------------------------
    # Docker firewall helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _binary(address: str) -> str:
        return "ip6tables" if ipaddress.ip_address(address).version == 6 else "iptables"

    @staticmethod
    def _digest(*parts: object) -> str:
        raw = "|".join(str(part) for part in parts).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:20]

    @staticmethod
    def _run_probe(runner, command: list[str], timeout: int) -> bool:
        """Return whether an exact iptables rule exists; command errors fail closed."""
        try:
            result = runner(command, check=False, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as exc:
            raise FirewallError(f"Required command not found: {command[0]}") from exc
        except Exception as exc:
            raise FirewallError(f"Cannot inspect firewall rule with {command[0]}") from exc
        return result.returncode == 0

    def _ensure_rule(self, binary: str, chain: str, specification: list[str], *,
                     position: int = 1) -> bool:
        """Ensure an exact rule exists; insert only that rule when absent."""
        self.commands.run([binary, "-S", chain])
        probe = [binary, "-C", chain, *specification]
        if self._run_probe(self.commands.runner, probe, self.config.command_timeout):
            return False
        insert = [binary, "-I", chain, str(position), *specification]
        self.commands.run(insert)
        if not self._run_probe(self.commands.runner, probe, self.config.command_timeout):
            raise FirewallError(f"Firewall rule verification failed in {chain}")
        return True

    def _remove_rule(self, binary: str, chain: str, specification: list[str]) -> bool:
        """Delete one exact rule and verify that no matching copy remains."""
        probe = [binary, "-C", chain, *specification]
        if not self._run_probe(self.commands.runner, probe, self.config.command_timeout):
            return False
        # Delete repeated copies one at a time. Every invocation removes only
        # the exact rule specification owned by this service.
        while self._run_probe(self.commands.runner, probe, self.config.command_timeout):
            self.commands.run([binary, "-D", chain, *specification])
        if self._run_probe(self.commands.runner, probe, self.config.command_timeout):
            raise FirewallError(f"Firewall rule deletion verification failed in {chain}")
        return True

    def _docker_identity(self, endpoint) -> str:
        return self._digest(endpoint.container_id, endpoint.container_port,
                            endpoint.protocol, endpoint.address)

    def _docker_allow_spec(self, endpoint, source: str) -> list[str]:
        tag = "pim-" + self._digest(self._docker_identity(endpoint), source) + "-allow"
        return ["-s", source, "-d", endpoint.address, "-p", endpoint.protocol,
                "--dport", str(endpoint.container_port), "-m", "comment",
                "--comment", tag, "-j", "ACCEPT"]

    def _docker_drop_spec(self, endpoint) -> list[str]:
        tag = "pim-" + self._docker_identity(endpoint) + "-guard"
        return ["-d", endpoint.address, "-p", endpoint.protocol,
                "--dport", str(endpoint.container_port), "-m", "comment",
                "--comment", tag, "-j", "DROP"]

    def _proxy_allow_spec(self, host_port: int, protocol: str, source: str,
                          host_ip: str) -> list[str]:
        tag = "pim-" + self._digest("proxy", host_ip, host_port, protocol, source) + "-allow"
        args = ["-s", source]
        if host_ip != "::":
            args.extend(["-d", host_ip])
        args.extend(["-p", protocol, "--dport", str(host_port),
                     "-m", "comment", "--comment", tag, "-j", "ACCEPT"])
        return args

    def _proxy_drop_spec(self, host_port: int, protocol: str, host_ip: str) -> list[str]:
        tag = "pim-" + self._digest("proxy", host_ip, host_port, protocol) + "-guard"
        args: list[str] = []
        if host_ip != "::":
            args.extend(["-d", host_ip])
        args.extend(["-p", protocol, "--dport", str(host_port),
                     "-m", "comment", "--comment", tag, "-j", "DROP"])
        return args

    @staticmethod
    def _is_ipv6_host_binding(host_ip: str) -> bool:
        if host_ip == "::":
            return True
        try:
            return ipaddress.ip_address(host_ip).version == 6
        except ValueError:
            return False

    def _ensure_endpoint_guard(self, endpoint) -> tuple[str, list[str]]:
        binary = self._binary(endpoint.address)
        drop_spec = self._docker_drop_spec(endpoint)
        self._ensure_rule(binary, "DOCKER-USER", drop_spec, position=1)
        return binary, drop_spec

    def _ensure_proxy_guards(self, endpoint) -> list[tuple[str, int, str, list[str]]]:
        """Protect IPv6 docker-proxy listeners which bypass FORWARD/DOCKER-USER."""
        guards: list[tuple[str, int, str, list[str]]] = []
        for host_ip, host_port in endpoint.published_bindings:
            if not self._is_ipv6_host_binding(host_ip):
                continue
            binary = "ip6tables"
            drop_spec = self._proxy_drop_spec(host_port, endpoint.protocol, host_ip)
            self._ensure_rule(binary, "INPUT", drop_spec, position=1)
            guards.append((binary, host_port, host_ip, drop_spec))
        return guards

    def _record_guard(self, endpoint, binary: str, drop_spec: list[str]) -> None:
        self.ledger.add({
            "kind": "guard", "container_id": endpoint.container_id,
            "container": endpoint.container_name, "port": endpoint.container_port,
            "protocol": endpoint.protocol, "destination": endpoint.address,
            "binary": binary, "chain": "DOCKER-USER", "drop_args": drop_spec,
        })

    def _record_proxy_guard(self, endpoint, binary: str, host_port: int,
                            host_ip: str, drop_spec: list[str]) -> None:
        self.ledger.add({
            "kind": "proxy_guard", "container_id": endpoint.container_id,
            "container": endpoint.container_name, "port": endpoint.container_port,
            "protocol": endpoint.protocol, "host_port": host_port,
            "host_ip": host_ip, "binary": binary, "chain": "INPUT",
            "drop_args": drop_spec,
        })

    def _install_endpoint(self, endpoint, source: str) -> bool:
        """Install guard first, then source allow; return whether source matched."""
        binary, drop_spec = self._ensure_endpoint_guard(endpoint)
        self._record_guard(endpoint, binary, drop_spec)

        source_family = ipaddress.ip_address(source).version
        endpoint_family = ipaddress.ip_address(endpoint.address).version
        matched = False
        if source_family == endpoint_family:
            allow_spec = self._docker_allow_spec(endpoint, source)
            self._ensure_rule(binary, "DOCKER-USER", allow_spec, position=1)
            try:
                self.ledger.add({
                    "kind": "allow", "container_id": endpoint.container_id,
                    "container": endpoint.container_name, "port": endpoint.container_port,
                    "protocol": endpoint.protocol, "source": source,
                    "destination": endpoint.address, "binary": binary,
                    "chain": "DOCKER-USER", "allow_args": allow_spec,
                })
            except Exception:
                # Do not leave an untracked source exception if the durable
                # ledger cannot be committed. The deny guard remains in place.
                self._remove_rule(binary, "DOCKER-USER", allow_spec)
                raise
            matched = True

        # For an IPv6 host binding handled by docker-proxy, filter at INPUT.
        # This is independent of the container network address family.
        for proxy_binary, host_port, host_ip, proxy_drop in self._ensure_proxy_guards(endpoint):
            self._record_proxy_guard(endpoint, proxy_binary, host_port, host_ip, proxy_drop)
            if source_family == 6:
                allow_spec = self._proxy_allow_spec(host_port, endpoint.protocol, source, host_ip)
                self._ensure_rule(proxy_binary, "INPUT", allow_spec, position=1)
                try:
                    self.ledger.add({
                        "kind": "proxy_allow", "container_id": endpoint.container_id,
                        "container": endpoint.container_name, "port": endpoint.container_port,
                        "protocol": endpoint.protocol, "source": source,
                        "destination": endpoint.address, "host_port": host_port,
                        "host_ip": host_ip, "binary": proxy_binary,
                        "chain": "INPUT", "allow_args": allow_spec,
                    })
                except Exception:
                    self._remove_rule(proxy_binary, "INPUT", allow_spec)
                    raise
                matched = True
        return matched

    def reconcile_docker_rules(self) -> int:
        """Restore this service's exact Docker rules after a Docker restart.

        The systemd unit is ordered after docker.service. Only records owned by
        this service are replayed; no chain is flushed and no foreign rule is
        modified. Guards are restored before source ACCEPT entries.
        """
        with self._docker_lock:
            records = self.ledger.records()
            restored = 0
            ordered = sorted(records, key=lambda item: 1 if item.get("kind") in {"allow", "proxy_allow"} else 0)
            for record in ordered:
                kind = record.get("kind", "legacy" if record.get("delete_args") else "allow")
                if kind not in {"guard", "proxy_guard", "allow", "proxy_allow"}:
                    continue
                binary = record.get("binary")
                chain = record.get("chain")
                specification = (record.get("drop_args") if kind in {"guard", "proxy_guard"}
                                 else record.get("allow_args"))
                if not binary or not chain or not specification:
                    raise FirewallError("Docker rule ledger contains an incomplete rule record")
                if self._ensure_rule(binary, chain, specification, position=1):
                    restored += 1
            return restored

    def add_docker(self, container: str, port: int, source: str) -> str:
        source = self._validate_source(source)
        with self._docker_lock:
            endpoints = self.docker.endpoints(container, port)
            matched = False
            for endpoint in endpoints:
                matched = self._install_endpoint(endpoint, source) or matched
            if not matched:
                raise FirewallError(
                    "No Docker forwarding or IPv6 published-proxy path matches the source address family"
                )
            return f"ensured Docker source allowlist for container port={port}"

    def _inspect_identity(self, container: str) -> tuple[str, str]:
        try:
            raw = self.commands.run(["docker", "inspect", container])
            item = json.loads(raw)[0]
            return str(item["Id"]), str(item.get("Name", "")).lstrip("/") or container
        except (FirewallError, ValueError, KeyError, TypeError, IndexError):
            return "", container

    @staticmethod
    def _matches_record(record: dict, container_id: str, container_name: str,
                        port: int, source: str | None) -> bool:
        same_container = (
            record.get("container_id") == container_id
            or (container_name and record.get("container") == container_name)
        )
        kind = record.get("kind", "legacy" if record.get("delete_args") else "allow")
        return (same_container and record.get("port") == port
                and kind in {"allow", "proxy_allow", "legacy"}
                and (source is None or record.get("source") == source))

    def _delete_docker(self, container: str, port: int, source: str | None) -> int:
        """Remove selected allow rules while retaining deny guards.

        Guard rules are installed for currently discovered endpoints before any
        allow is removed. The ledger is updated only after the corresponding
        kernel rule is confirmed absent. This avoids the previous failure mode
        where the ledger was emptied even though the firewall rule survived.
        """
        with self._docker_lock:
            container_id, container_name = self._inspect_identity(container)
            current_endpoints = []
            try:
                current_endpoints = self.docker.endpoints(container, port)
            except FirewallError:
                # The container may have stopped or been recreated. Previously
                # recorded exact rules can still be removed from the ledger.
                pass

            # Fail closed before removing any known allow entry. This also
            # handles delete requests when the ledger is empty: Docker's own
            # broad DOCKER ACCEPT must not become an implicit allow-all.
            for endpoint in current_endpoints:
                binary, drop_spec = self._ensure_endpoint_guard(endpoint)
                self._record_guard(endpoint, binary, drop_spec)
                for proxy_binary, host_port, host_ip, proxy_drop in self._ensure_proxy_guards(endpoint):
                    self._record_proxy_guard(endpoint, proxy_binary, host_port, host_ip, proxy_drop)

            all_records = self.ledger.records()

            # If the container is temporarily unavailable, restore guards from
            # the exact durable specifications before deleting any allow rule.
            for record in all_records:
                kind = record.get("kind")
                same_container = (record.get("container_id") == container_id
                                  or (container_name and record.get("container") == container_name))
                if not same_container or record.get("port") != port:
                    continue
                if kind not in {"guard", "proxy_guard"}:
                    continue
                binary = record.get("binary")
                chain = record.get("chain")
                drop_spec = record.get("drop_args")
                if not binary or not chain or not drop_spec:
                    raise FirewallError("Docker guard ledger contains an incomplete rule record")
                self._ensure_rule(binary, chain, drop_spec, position=1)

            selected = [record for record in all_records if self._matches_record(
                record, container_id, container_name, port, source
            )]
            removed_records: list[dict] = []
            deleted = 0
            for record in selected:
                kind = record.get("kind", "legacy" if record.get("delete_args") else "allow")
                if kind == "legacy" and record.get("delete_args"):
                    # Compatibility with the previous Ubuntu UFW-routed-rule
                    # ledger: remove only the exact rule created by this app.
                    self._ufw(record["delete_args"])
                    removed_records.append(record)
                    deleted += 1
                    continue

                allow_spec = record.get("allow_args")
                binary = record.get("binary")
                chain = record.get("chain")
                if not allow_spec or not binary or not chain:
                    # Never discard malformed records: keep them for diagnosis.
                    continue
                if self._remove_rule(binary, chain, allow_spec):
                    deleted += 1
                removed_records.append(record)

            # Persist only after each selected rule is verified absent. Guard
            # records are intentionally retained so this port remains closed
            # to unlisted sources after delete-one and delete-all operations.
            self.ledger.remove_records(removed_records)
            return deleted

    def delete_docker(self, container: str, port: int, source: str) -> int:
        return self._delete_docker(container, port, self._validate_source(source))

    def delete_all_docker(self, container: str, port: int) -> int:
        return self._delete_docker(container, port, None)
