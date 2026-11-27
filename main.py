#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP entry point for port-ip-manager.

This module is intentionally limited to service ingress:
  * load the service configuration;
  * parse and validate the configured HTTP parameter names;
  * authenticate the caller;
  * dispatch a normalized operation to the selected platform adapter.

Operating-system detection and firewall commands belong to adapters/, not here.
"""
from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from core.auth import AuthGuard
from core.config import Config, load_config
from core.dispatcher import Dispatcher
from core.request import OperationRequest, RequestError
from adapters.factory import create_adapter
from adapters.common import FirewallError


class PortIpRequestHandler(BaseHTTPRequestHandler):
    server_version = "PortIPManager/2.0"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        # Never log self.path: the configured password is sent as a query value.
        logging.info("HTTP peer=%s " + fmt, self.client_address[0], *args)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        config: Config = self.server.config  # type: ignore[attr-defined]
        guard: AuthGuard = self.server.auth_guard  # type: ignore[attr-defined]
        dispatcher: Dispatcher = self.server.dispatcher  # type: ignore[attr-defined]
        peer = self.client_address[0]
        parsed = urlsplit(self.path)

        if parsed.path != "/":
            self._send_json(404, {"ok": False, "error": "not_found"})
            return

        try:
            params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False,
                              max_num_fields=config.max_query_fields)
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid_query"})
            return

        # Reject duplicates for every configured field. This avoids ambiguity
        # where proxies and application code might choose different values.
        field_names = config.parameter_names
        for logical_name, actual_name in field_names.items():
            if len(params.get(actual_name, [])) > 1:
                self._send_json(400, {"ok": False, "error": f"duplicate_parameter_{logical_name}"})
                return

        supplied_password = params.get(config.password_param, [""])[0]
        if not supplied_password:
            self._send_json(401, {"ok": False, "error": "password_required"})
            return

        authenticated, wait_seconds = guard.authenticate(peer, supplied_password, config.password)
        if not authenticated:
            if wait_seconds > 0:
                self._send_json(429, {
                    "ok": False,
                    "error": "authentication_failed_or_locked",
                    "retry_after_seconds": wait_seconds,
                })
            else:
                self._send_json(401, {"ok": False, "error": "authentication_failed"})
            return

        try:
            request = OperationRequest.from_query(params, config)
            result = dispatcher.execute(request)
            logging.info(
                "operation=%s scope=%s port=%s container=%s ip=%s peer=%s result=%s",
                request.action, request.scope, request.port,
                request.container or "-", request.ip or "-", peer, result,
            )
            self._send_json(200, {"ok": True, **result})
        except RequestError as exc:
            self._send_json(exc.status_code, {"ok": False, "error": exc.code, "detail": str(exc)})
        except FirewallError as exc:
            logging.exception("firewall operation failed peer=%s", peer)
            self._send_json(502, {"ok": False, "error": "firewall_operation_failed", "detail": str(exc)})
        except Exception:
            logging.exception("unhandled request failure peer=%s", peer)
            self._send_json(500, {"ok": False, "error": "internal_error"})

    def do_POST(self) -> None:  # noqa: N802
        self._send_json(405, {"ok": False, "error": "method_not_allowed"})

    def do_PUT(self) -> None:  # noqa: N802
        self._send_json(405, {"ok": False, "error": "method_not_allowed"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json(405, {"ok": False, "error": "method_not_allowed"})


class PortIpHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler, config: Config):
        super().__init__(address, handler)
        self.config = config
        self.auth_guard = AuthGuard(config.error_delays)
        adapter = create_adapter(config)
        self.dispatcher = Dispatcher(config, adapter)


def main() -> None:
    config = load_config()
    logging.basicConfig(
        filename=config.log_file,
        level=getattr(logging, config.log_level),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logging.info("starting listen=%s:%s platform=%s host_ports=%s docker_ports=%s",
                 config.listen_host, config.listen_port, config.platform,
                 sorted(config.host_ports), sorted(config.docker_ports))
    server = PortIpHTTPServer((config.listen_host, config.listen_port), PortIpRequestHandler, config)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        logging.info("shutdown requested")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
