"""Keep automatic Go provisioning offline in pytest and its child commands."""
from __future__ import annotations

from collections.abc import Callable

import pytest

# The real transport, kept for tests that drive it through a fake opener which opens no sockets.
original_download: Callable[..., None] | None = None


def pytest_configure(config: pytest.Config) -> None:
    # Override the developer's setting before collecting tests or starting workers.
    # Fixture-based provisioning tests replace the transport with local archive bytes.
    from csk.builds import go_provision

    global original_download

    def refuse_transfer(*_args: object) -> None:
        pytest.fail("the test suite may only provision Go from an offline fixture")

    if original_download is None:
        original_download = go_provision._download
    patch = pytest.MonkeyPatch()
    patch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    patch.setattr(go_provision, "_download", refuse_transfer)
    config.add_cleanup(patch.undo)
