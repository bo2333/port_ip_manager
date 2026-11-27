#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Environment configuration and strict validation for port-ip-manager."""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass


class ConfigError(RuntimeError):
    """Raised when service configuration is missing or invalid."""


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _required(name: str) -> str:
    value = _env(name)
    if not value:
        raise ConfigError(f"Required environment variable is empty: {name}")
    return value


def _ports(name: str) -> frozenset[int]:
    raw = _env(name)
    values: set[int] = set()
    if not raw:
        return frozenset()
    for token in raw.split(","):
        token = token.strip()
        if not token or not token.isdecimal():
            raise ConfigError(f"{name} contains an invalid port: {token!r}")
        port = int(token)
        if not 1 <= port <= 65535:
            raise ConfigError(f"{name} port is out of range: {port}")
        values.add(port)
    return frozenset(values)


def _positive_seconds(name: str, default: str) -> tuple[int, ...]:
    raw = _env(name, default)
    try:
        values = tuple(int(item.strip()) for item in raw.split(","))
    except ValueError as exc:
        raise ConfigError(f"{name} must be comma-separated positive integers") from exc
    if not values or any(value <= 0 for value in values):
        raise ConfigError(f"{name} must contain positive seconds")
    return values


def _parameter(name: str, default: str, *, required: bool = True) -> str:
    value = _env(name, default)
    if required and not value:
        raise ConfigError(f"{name} must not be empty")
    if value and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", value):
        raise ConfigError(f"{name} is not a valid query parameter name")
    return value


@dataclass(frozen=True)
class Config:
    listen_host: str
    listen_port: int
    log_file: str
    log_level: str
    password: str
    error_delays: tuple[int, ...]
    password_param: str
    port_param: str
    action_param: str
    ip_param: str
    container_param: str
    host_ports: frozenset[int]
    docker_ports: frozenset[int]
    platform: str
    state_file: str
    command_timeout: int = 30
    max_query_fields: int = 32

    @property
    def parameter_names(self) -> dict[str, str]:
        result = {
            "password": self.password_param,
            "port": self.port_param,
            "action": self.action_param,
        }
        if self.ip_param:
            result["ip"] = self.ip_param
        if self.container_param:
            result["container"] = self.container_param
        return result


def detect_platform() -> str:
    """Detect only the explicitly supported distribution families."""
    data: dict[str, str] = {}
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as stream:
            for line in stream:
                if "=" in line:
                    key, value = line.rstrip("\n").split("=", 1)
                    data[key] = value.strip().strip('"').lower()
    except OSError as exc:
        raise ConfigError("Cannot read /etc/os-release") from exc

    distro = data.get("ID", "")
    version = data.get("VERSION_ID", "")
    try:
        major = int(version.split(".", 1)[0])
    except (ValueError, IndexError):
        raise ConfigError(f"Unsupported or unrecognized OS version: {distro} {version}")

    if distro == "ubuntu" and major in (22, 24) or distro == "ubuntu" and major >= 26:
        return "ubuntu"
    if distro in ("centos", "centos-stream") and major in (9, 10):
        return "centos"
    raise ConfigError(f"Unsupported operating system: {distro} {version}; supported: Ubuntu 22/24/26+, CentOS 9/10")


def load_config() -> Config:
    host = _env("PIM_LISTEN_HOST", "127.0.0.1")
    if not host:
        raise ConfigError("PIM_LISTEN_HOST must not be empty")
    try:
        listen_port = int(_env("PIM_LISTEN_PORT", "8090"))
    except ValueError as exc:
        raise ConfigError("PIM_LISTEN_PORT must be an integer") from exc
    if not 1 <= listen_port <= 65535:
        raise ConfigError("PIM_LISTEN_PORT must be between 1 and 65535")

    log_file = _env("PIM_LOG_FILE", "/var/log/port-ip-manager.log")
    if not log_file:
        raise ConfigError("PIM_LOG_FILE must not be empty")
    level = _env("PIM_LOG_LEVEL", "INFO").upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("PIM_LOG_LEVEL is invalid")

    password = _required("PIM_PASSWORD")
    error_delays = _positive_seconds("PIM_ERR_SEC", "120,180,600,1200,7200")
    password_param = _parameter("PIM_PASSWORD_PARAM", "pas")
    port_param = _parameter("PIM_PORTS_PARAM", "port")
    action_param = _parameter("PIM_ACT", "act")
    ip_param = _parameter("PIM_IP_PARAM", "ip", required=False)
    container_param = _parameter("PIM_CNTR_PARAM", "cntr", required=False)
    names = [password_param, port_param, action_param]
    names.extend(value for value in (ip_param, container_param) if value)
    if len(names) != len(set(names)):
        raise ConfigError("Configured query parameter names must be unique")

    host_ports = _ports("PIM_PORTS")
    docker_ports = _ports("PIM_DOCKER_PORTS")
    platform = _env("PIM_PLATFORM") or detect_platform()
    if platform not in {"ubuntu", "centos"}:
        raise ConfigError("PIM_PLATFORM must be ubuntu or centos")
    state_file = _env("PIM_STATE_FILE", "/var/lib/port-ip-manager/docker-rules.json")

    if host_ports and not shutil.which("ufw" if platform == "ubuntu" else "firewall-cmd"):
        raise ConfigError(f"Required firewall command is missing for {platform}")
    return Config(host, listen_port, log_file, level, password, error_delays,
                  password_param, port_param, action_param, ip_param, container_param,
                  host_ports, docker_ports, platform, state_file)
