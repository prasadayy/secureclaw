import json

import pytest

from secureclaw.execution import ExecutionRequest

from secureclaw.execution_config import (
    load_execution_broker,
)


@pytest.fixture
def home(tmp_path):

    root = tmp_path / "secureclaw"
    root.mkdir()

    workspace = root / "workspace"
    workspace.mkdir()

    (workspace / "public.txt").write_text(
        "Approved execution content",
        encoding="utf-8",
    )

    return root


def configure(home, config):

    (home / "execution.json").write_text(
        json.dumps(config),
        encoding="utf-8",
    )


def load(home, **overrides):

    settings = {
        "require_workflow": True,
        "require_session": True,
        "mode": "enforce",
    }

    settings.update(overrides)

    return load_execution_broker(
        home,
        **settings,
    )


def test_missing_config_disables_execution(home):

    broker = load(home)

    assert broker.enabled is False

    result = broker.execute(
        ExecutionRequest("file.read", "public.txt")
    )

    assert result.executed is False
    assert result.output is None


def test_explicit_disabled_config(home):

    configure(home, {"enabled": False})

    assert load(home).enabled is False


def test_empty_config_disables_execution(home):

    configure(home, {})

    assert load(home).enabled is False


def test_valid_enabled_config(home):

    configure(home, {"enabled": True})

    broker = load(home)

    assert broker.enabled is True

    result = broker.execute(
        ExecutionRequest("file.read", "public.txt")
    )

    assert result.executed is True
    assert result.output == "Approved execution content"


@pytest.mark.parametrize(
    "value",
    ["true", "false", 1, 0, None, [], {}],
)
def test_invalid_enabled_values(home, value):

    configure(home, {"enabled": value})

    with pytest.raises(
        ValueError,
        match="execution enabled must be a boolean",
    ):
        load(home)


def test_unknown_configuration_setting(home):

    configure(
        home,
        {
            "enabled": True,
            "workspace": "/etc",
        },
    )

    with pytest.raises(
        ValueError,
        match="unknown execution configuration setting",
    ):
        load(home)


def test_invalid_configuration_type(home):

    configure(home, [])

    with pytest.raises(
        ValueError,
        match="invalid execution configuration",
    ):
        load(home)


def test_malformed_configuration(home):

    (home / "execution.json").write_text(
        '{"enabled":',
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load(home)


def test_duplicate_configuration_keys(home):

    (home / "execution.json").write_text(
        '{"enabled": false, "enabled": true}',
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="duplicate execution configuration key",
    ):
        load(home)


def test_execution_requires_workflow(home):

    configure(home, {"enabled": True})

    with pytest.raises(
        ValueError,
        match="execution requires mandatory",
    ):
        load(home, require_workflow=False)


def test_execution_requires_session(home):

    configure(home, {"enabled": True})

    with pytest.raises(
        ValueError,
        match="execution requires mandatory",
    ):
        load(home, require_session=False)


def test_execution_rejects_shadow_mode(home):

    configure(home, {"enabled": True})

    with pytest.raises(
        ValueError,
        match="execution requires mandatory",
    ):
        load(home, mode="shadow")


def test_execution_requires_supervisor(home):

    configure(home, {"enabled": True})

    with pytest.raises(
        ValueError,
        match="execution requires mandatory",
    ):
        load(home, mode=None)


def test_missing_workspace(home):

    configure(home, {"enabled": True})

    workspace = home / "workspace"

    (workspace / "public.txt").unlink()
    workspace.rmdir()

    with pytest.raises(
        ValueError,
        match="execution workspace must be a directory",
    ):
        load(home)


def test_workspace_cannot_be_regular_file(home):

    configure(home, {"enabled": True})

    workspace = home / "workspace"

    (workspace / "public.txt").unlink()
    workspace.rmdir()
    workspace.write_text("not a directory")

    with pytest.raises(
        ValueError,
        match="execution workspace must be a directory",
    ):
        load(home)


def test_workspace_cannot_be_symlink(home):

    configure(home, {"enabled": True})

    workspace = home / "workspace"

    (workspace / "public.txt").unlink()
    workspace.rmdir()

    outside = home.parent / "outside"
    outside.mkdir()

    workspace.symlink_to(
        outside,
        target_is_directory=True,
    )

    with pytest.raises(
        ValueError,
        match="execution workspace cannot be a symlink",
    ):
        load(home)


def test_disabled_execution_allows_legacy_mode(home):

    configure(home, {"enabled": False})

    broker = load(
        home,
        require_workflow=False,
        require_session=False,
        mode=None,
    )

    assert broker.enabled is False
