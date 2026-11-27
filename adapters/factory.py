#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Select the platform adapter outside the HTTP entry point."""
from adapters.ubuntu.adapter import UbuntuAdapter
from adapters.centos.adapter import CentOSAdapter


def create_adapter(config):
    if config.platform == "ubuntu":
        return UbuntuAdapter(config)
    if config.platform == "centos":
        return CentOSAdapter(config)
    raise RuntimeError(f"No adapter for platform: {config.platform}")
