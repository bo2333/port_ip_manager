#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Translate configured query fields into a normalized operation request."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Mapping

from core.config import Config


class RequestError(ValueError):
    def __init__(self, code: str, detail: str, status_code: int = 400):
        super().__init__(detail)
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class OperationRequest:
    action: str
    port: int
    ip: str | None
    container: str | None

    @property
    def scope(self) -> str:
        return "docker" if self.container else "host"

    @classmethod
    def from_query(cls, params: Mapping[str, list[str]], config: Config) -> "OperationRequest":
        def value(name: str, default: str = "") -> str:
            field = getattr(config, name)
            return params.get(field, [default])[0].strip()

        port_text = value("port_param")
        if not port_text.isdecimal():
            raise RequestError("valid_port_required", "A single numeric port is required")
        port = int(port_text)
        container = value("container_param") if config.container_param else ""
        ip_text = value("ip_param") if config.ip_param else ""
        action_text = value("action_param").lower()

        # The environment template documents add|del. Accept only these values
        # to avoid accidental semantic aliases or ambiguous delete behavior.
        if action_text not in {"add", "del"}:
            raise RequestError("invalid_action", "Action must be add or del")
        action = "delete" if action_text == "del" else "add"

        allowed_ports = config.docker_ports if container else config.host_ports
        if not allowed_ports:
            scope = "Docker" if container else "host"
            raise RequestError("scope_disabled", f"No {scope} ports are configured", 403)
        if port not in allowed_ports:
            raise RequestError("port_not_managed", "Port is not in the configured allowlist", 403)

        if container:
            if len(container) > 128 or not all(ch.isalnum() or ch in "_.-" for ch in container):
                raise RequestError("invalid_container", "Container must be a Docker name or ID")
        normalized_ip: str | None = None
        if ip_text:
            try:
                normalized_ip = str(ipaddress.ip_address(ip_text))
            except ValueError as exc:
                raise RequestError("invalid_ip", "IP must be one IPv4 or IPv6 address") from exc
        if action == "add" and normalized_ip is None:
            raise RequestError("ip_required", "IP is required for add")
        return cls(action, port, normalized_ip, container or None)
