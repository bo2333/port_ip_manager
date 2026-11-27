#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dispatch normalized operations to a platform-specific firewall adapter."""
from __future__ import annotations

from core.config import Config
from core.request import OperationRequest, RequestError


class Dispatcher:
    def __init__(self, config: Config, adapter):
        self.config = config
        self.adapter = adapter

    def execute(self, request: OperationRequest) -> dict:
        if request.scope == "host":
            if request.action == "add":
                detail = self.adapter.add_host(request.port, request.ip)
                return {"action": "add", "scope": "host", "port": request.port,
                        "ip": request.ip, "detail": detail}
            if request.ip:
                deleted = self.adapter.delete_host(request.port, request.ip)
                return {"action": "delete", "scope": "host", "port": request.port,
                        "ip": request.ip, "deleted": deleted}
            deleted = self.adapter.delete_all_host(request.port)
            return {"action": "delete_all", "scope": "host", "port": request.port,
                    "deleted": deleted}

        if request.action == "add":
            detail = self.adapter.add_docker(request.container, request.port, request.ip)
            return {"action": "add", "scope": "docker", "container": request.container,
                    "container_port": request.port, "ip": request.ip, "detail": detail}
        if request.ip:
            deleted = self.adapter.delete_docker(request.container, request.port, request.ip)
            return {"action": "delete", "scope": "docker", "container": request.container,
                    "container_port": request.port, "ip": request.ip, "deleted": deleted}
        deleted = self.adapter.delete_all_docker(request.container, request.port)
        return {"action": "delete_all", "scope": "docker", "container": request.container,
                "container_port": request.port, "deleted": deleted}
