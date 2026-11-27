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
            network_map = item.get("NetworkSettings", {}).get("Networks", {})
            ports = item.get("NetworkSettings", {}).get("Ports", {}) or {}
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise FirewallError("Docker inspect returned an invalid container description") from exc

        found_protocols: set[str] = set()
        for key, bindings in ports.items():
            try:
                internal_text, protocol = key.split("/", 1)
                internal_port = int(internal_text)
            except (ValueError, AttributeError):
                continue
            if internal_port != port or protocol not in {"tcp", "udp"}:
                continue
            # A null binding means the port is not published to the host.
            if isinstance(bindings, list) and bindings:
                found_protocols.add(protocol)

        if not found_protocols:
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
                for protocol in sorted(found_protocols):
                    endpoints.append(DockerEndpoint(container_id, name, port, protocol, normalized))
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
            return value if isinstance(value, list) else []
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
            identity = (record["container_id"], record["port"], record["source"],
                        record["destination"], record["protocol"])
            if not any((r.get("container_id"), r.get("port"), r.get("source"),
                        r.get("destination"), r.get("protocol")) == identity for r in records):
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

    def records(self) -> list[dict]:
        with self._lock:
            return self._load()
