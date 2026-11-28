#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared command execution, Docker discovery and durable Docker-rule ledger.

The ledger is not an authentication database. It records only the exact
firewall rule specifications created by this service, allowing delete requests
to remove rules even if a container has been recreated and its IP changed.
"""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


class FirewallError(RuntimeError):
    """A firewall or Docker command failed."""


@dataclass(frozen=True)
class DockerEndpoint:
    container_id: str
    container_name: str
    container_port: int
    protocol: str
    address: str
    # Published host bindings are retained for IPv6 userland-proxy protection.
    # Each item is (host_ip, host_port); wildcard IPv6 bindings are represented
    # by "::" and are filtered at the host INPUT hook when no routed IPv6
    # container address exists.
    published_bindings: tuple[tuple[str, int], ...] = ()


class CommandRunner:
    def __init__(self, timeout: int = 30, runner: Callable = subprocess.run):
        self.timeout = timeout
        self.runner = runner

    def run(self, command: list[str], *, check: bool = True) -> str:
        try:
            result = self.runner(command, check=False, capture_output=True,
                                 text=True, timeout=self.timeout)
        except FileNotFoundError as exc:
            raise FirewallError(f"Required command not found: {command[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise FirewallError(f"Command timed out: {command[0]}") from exc
        output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
        if check and result.returncode != 0:
            raise FirewallError(output or f"Command exited with status {result.returncode}: {command[0]}")
        return output


class DockerDiscovery:
    def __init__(self, commands: CommandRunner):
        self.commands = commands

    def endpoints(self, container: str, port: int) -> list[DockerEndpoint]:
        raw = self.commands.run(["docker", "inspect", container])
        try:
            document = json.loads(raw)
            if not isinstance(document, list) or not document:
                raise ValueError("empty inspect result")
            item = document[0]
            container_id = str(item["Id"])
            name = str(item.get("Name", "")).lstrip("/") or container
            network_map = item.get("NetworkSettings", {}).get("Networks", {}) or {}
            ports = item.get("NetworkSettings", {}).get("Ports", {}) or {}
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise FirewallError("Docker inspect returned an invalid container description") from exc

        published_by_protocol: dict[str, list[tuple[str, int]]] = {}
        for key, bindings in ports.items():
            try:
                internal_text, protocol = key.split("/", 1)
                internal_port = int(internal_text)
            except (ValueError, AttributeError):
                continue
            if internal_port != port or protocol not in {"tcp", "udp"}:
                continue
            # A null binding means the port is not published to the host.
            if not isinstance(bindings, list) or not bindings:
                continue
            published: list[tuple[str, int]] = []
            for binding in bindings:
                if not isinstance(binding, dict):
                    continue
                host_ip = str(binding.get("HostIp") or "0.0.0.0")
                try:
                    host_port = int(binding.get("HostPort", ""))
                    # Validate non-wildcard addresses but preserve Docker's
                    # wildcard literals for family detection.
                    if host_ip not in {"0.0.0.0", "::"}:
                        host_ip = str(ipaddress.ip_address(host_ip))
                    if not 1 <= host_port <= 65535:
                        continue
                except (ValueError, TypeError):
                    continue
                published.append((host_ip, host_port))
            if published:
                published_by_protocol[protocol] = published

        if not published_by_protocol:
            raise FirewallError(
                f"Container {name!r} has no published TCP/UDP mapping for internal port {port}"
            )

        endpoints: list[DockerEndpoint] = []
        for network_name, network in network_map.items():
            for key in ("IPAddress", "GlobalIPv6Address"):
                address = (network or {}).get(key, "")
                if not address:
                    continue
                try:
                    normalized = str(ipaddress.ip_address(address))
                except ValueError:
                    continue
                for protocol in sorted(published_by_protocol):
                    endpoints.append(DockerEndpoint(
                        container_id, name, port, protocol, normalized,
                        tuple(published_by_protocol[protocol]),
                    ))
        if not endpoints:
            raise FirewallError(f"Container {name!r} has no usable IPv4/IPv6 network address")
        return endpoints


class DockerRuleLedger:
    """Atomic JSON ledger of rules created by the Docker adapter."""
    def __init__(self, path: str):
        self.path = Path(path)
        self._lock = threading.RLock()

    def _load(self) -> list[dict]:
        try:
            with self.path.open("r", encoding="utf-8") as stream:
                value = json.load(stream)
            if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
                raise FirewallError(f"Docker rule ledger has an invalid format: {self.path}")
            return value
        except FileNotFoundError:
            return []
        except (OSError, json.JSONDecodeError):
            raise FirewallError(f"Cannot read Docker rule ledger: {self.path}")

    def _save(self, records: list[dict]) -> None:
        self.path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".docker-rules-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(records, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def add(self, record: dict) -> None:
        with self._lock:
            records = self._load()
            kind = record.get("kind", "legacy" if record.get("delete_args") else "allow")
            identity = (kind, record["container_id"], record["port"],
                        record.get("source"),
                        None if kind in {"proxy_guard", "proxy_allow"} else record.get("destination"),
                        record.get("protocol"), record.get("host_port"), record.get("host_ip"))
            if not any((r.get("kind", "legacy" if r.get("delete_args") else "allow"),
                        r.get("container_id"), r.get("port"), r.get("source"),
                        None if r.get("kind") in {"proxy_guard", "proxy_allow"} else r.get("destination"),
                        r.get("protocol"), r.get("host_port"), r.get("host_ip")) == identity
                       for r in records):
                records.append(record)
                self._save(records)

    def take(self, container_id: str, port: int, source: str | None,
             container_name: str | None = None) -> list[dict]:
        with self._lock:
            records = self._load()
            # Match by stable Docker ID first, and by exact container name as a
            # fallback so rules from a previous incarnation can be removed.
            selected = [r for r in records if
                        (r.get("container_id") == container_id or
                         (container_name and r.get("container") == container_name))
                        and r.get("port") == port
                        and (source is None or r.get("source") == source)]
            remaining = [r for r in records if r not in selected]
            if selected:
                self._save(remaining)
            return selected

    def remove_records(self, selected: list[dict]) -> None:
        """Remove exact records only after their firewall rules are verified absent."""
        if not selected:
            return
        with self._lock:
            records = self._load()
            remaining = list(records)
            for item in selected:
                try:
                    remaining.remove(item)
                except ValueError:
                    continue
            if len(remaining) != len(records):
                self._save(remaining)

    def records(self) -> list[dict]:
        with self._lock:
            return self._load()
