"""Keep automatic Go provisioning offline in pytest and its child commands."""
from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    # Override the developer's setting before collecting tests or starting workers.
    # Fixture-based provisioning tests replace the transport with local archive bytes.
    from csk.builds import go_provision

    def refuse_transfer(*_args: object) -> None:
        pytest.fail("the test suite may only provision Go from an offline fixture")

    patch = pytest.MonkeyPatch()
    patch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    patch.setattr(go_provision, "_download", refuse_transfer)
    config.add_cleanup(patch.undo)
