from pathlib import Path

import pytest

from csk.locking import LockOrderError, held_manager_home_lock, manager_config_write_lock


def test_nested_config_write_uses_only_the_witnessed_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    other = tmp_path / "other"

    # Nested config writes share the outer witness and cannot initialize a second home.
    with manager_config_write_lock(home):
        original = held_manager_home_lock(home)
        assert original is not None
        with manager_config_write_lock(home):
            assert held_manager_home_lock(home) is original
        with pytest.raises(LockOrderError, match="different manager-home lock"):
            with manager_config_write_lock(other):
                pytest.fail("a config write obtained a lock for a second home")
        assert not other.exists()
        original.assert_held()

    assert held_manager_home_lock(home) is None
    with manager_config_write_lock(other):
        assert held_manager_home_lock(other) is not None
