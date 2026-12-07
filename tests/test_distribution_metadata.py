# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
from importlib.metadata import distribution

import mcpshield


def test_qualified_distribution_preserves_cli_and_import():
    dist = distribution("nullvora-mcpshield")
    assert dist.metadata["Name"] == "nullvora-mcpshield"
    assert dist.version == mcpshield.__version__
    assert any(ep.name == "mcpshield" and ep.value == "mcpshield.cli:main" for ep in dist.entry_points)
