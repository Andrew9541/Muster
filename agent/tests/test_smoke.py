"""Temporary smoke test to confirm the agent package imports and pytest runs."""

import muster_agent


def test_agent_package_imports() -> None:
    """Verify the top-level agent package can be imported."""
    assert muster_agent.__name__ == "muster_agent"
