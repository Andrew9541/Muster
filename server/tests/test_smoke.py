"""Temporary smoke test to confirm the server package imports and pytest runs."""

import app


def test_app_package_imports() -> None:
    """Verify the top-level server application package can be imported."""
    assert app.__name__ == "app"
