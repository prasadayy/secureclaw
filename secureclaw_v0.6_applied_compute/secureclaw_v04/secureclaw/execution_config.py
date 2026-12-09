"""Fail-closed configuration for SecureClaw execution."""

import json

from pathlib import Path

from .execution import ExecutionBroker


def _unique_object(pairs):
    result = {}

    for key, value in pairs:

        if key in result:
            raise ValueError(
                "duplicate execution configuration key"
            )

        result[key] = value

    return result


def load_execution_broker(
    home: Path,
    *,
    require_workflow: bool,
    require_session: bool,
    mode: str | None,
) -> ExecutionBroker:

    home = Path(home)

    config_path = home / "execution.json"

    try:
        raw = config_path.read_text(
            encoding="utf-8"
        )

    except FileNotFoundError:
        return ExecutionBroker()

    config = json.loads(
        raw,
        object_pairs_hook=_unique_object,
    )

    if not isinstance(config, dict):
        raise ValueError(
            "invalid execution configuration"
        )

    if set(config) - {"enabled"}:
        raise ValueError(
            "unknown execution configuration setting"
        )

    enabled = config.get("enabled", False)

    if type(enabled) is not bool:
        raise ValueError(
            "execution enabled must be a boolean"
        )

    if not enabled:
        return ExecutionBroker()

    if (
        require_workflow is not True
        or require_session is not True
        or mode != "enforce"
    ):
        raise ValueError(
            "execution requires mandatory enforce-mode "
            "workflow sessions"
        )

    workspace = home / "workspace"

    if workspace.is_symlink():
        raise ValueError(
            "execution workspace cannot be a symlink"
        )

    if not workspace.is_dir():
        raise ValueError(
            "execution workspace must be a directory"
        )

    return ExecutionBroker(
        workspace=workspace,
        enabled=True,
    )
