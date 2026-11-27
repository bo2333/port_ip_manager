#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""In-memory authentication throttling; no credentials or counters are persisted."""
from __future__ import annotations

import hmac
import threading
import time
from dataclasses import dataclass
from typing import Callable


@dataclass
class FailureState:
    failures: int = 0
    blocked_until: float = 0.0


class AuthGuard:
    """Apply PIM_ERR_SEC delays by failed-attempt count, keyed by peer address.

    A peer is blocked after each incorrect password. After a short lock expires,
    the failure count is retained so the next delay can increase. Expiry of the
    final configured (longest) delay clears the complete state. A successful
    password always clears the state immediately. State is process-local only.

    The final configured delay is reused for failures beyond the list length.
    This honors the actual PIM_ERR_SEC values instead of hard-coding durations.
    """
    def __init__(self, delays: tuple[int, ...], clock: Callable[[], float] = time.monotonic):
        if not delays or any(value <= 0 for value in delays):
            raise ValueError("delays must contain positive seconds")
        self._delays = delays
        self._clock = clock
        self._states: dict[str, FailureState] = {}
        self._lock = threading.Lock()

    def authenticate(self, peer: str, supplied: str, expected: str) -> tuple[bool, int]:
        now = self._clock()
        with self._lock:
            state = self._states.get(peer)
            if state and state.blocked_until:
                if now < state.blocked_until:
                    return False, max(1, int(state.blocked_until - now))
                # The last configured delay is the terminal lockout. Clear it
                # after expiry; earlier delays expire but retain escalation count.
                terminal = state.failures >= len(self._delays)
                if terminal:
                    self._states.pop(peer, None)
                    state = None
                else:
                    state.blocked_until = 0.0

            if hmac.compare_digest(supplied, expected):
                self._states.pop(peer, None)
                return True, 0

            if state is None:
                state = FailureState()
                self._states[peer] = state
            state.failures += 1
            delay = self._delays[min(state.failures - 1, len(self._delays) - 1)]
            state.blocked_until = now + delay
            return False, delay
