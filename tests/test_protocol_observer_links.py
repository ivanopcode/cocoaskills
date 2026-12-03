"""The lifecycle observer must preserve the calling platform's hard-link semantics."""
import os

import pytest

from protocol_lifecycle_observations import _install_persistent_mutation_observer


def test_hard_link_observation_preserves_implicit_and_explicit_follow(tmp_path, monkeypatch):
    # The Windows backend accepts the ordinary link but rejects an explicit request to follow links.
    root = tmp_path.resolve(strict=True)
    original = root / "original"
    original.write_bytes(b"complete")
    link = os.link
    calls = []
    events = []

    def windows_link(source, destination, **options):
        calls.append(options)
        if options.get("follow_symlinks") is True:
            raise NotImplementedError("link: follow_symlinks=True unavailable on this platform")
        link(source, destination)

    monkeypatch.setattr(os, "link", windows_link)
    _install_persistent_mutation_observer(
        monkeypatch, (root,), [], on_event=lambda operation, path: events.append((operation, path)),
    )
    published = root / "published"
    refused = root / "refused"
    os.link(original, published)
    with pytest.raises(NotImplementedError, match="follow_symlinks=True unavailable"):
        os.link(original, refused, follow_symlinks=True)
    assert calls == [{}, {"follow_symlinks": True}]
    assert events == [
        ("os-link-source", original), ("os-link-destination", published),
        ("os-link-source", original), ("os-link-destination", refused),
    ]
    assert original.samefile(published) and published.read_bytes() == b"complete"
    assert not refused.exists()
