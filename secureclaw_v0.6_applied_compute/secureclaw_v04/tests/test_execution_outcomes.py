"""Phase 12E.2 structured execution outcome tests."""

import errno
import os

import pytest

from secureclaw.execution import (
    ExecutionBroker,
    ExecutionRequest,
)


@pytest.fixture
def broker_workspace(tmp_path):

    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)

    target = workspace / "public.txt"
    target.write_text("Approved content")
    target.chmod(0o600)

    broker = ExecutionBroker(
        workspace=workspace,
        enabled=True,
    )

    return broker, workspace


def read_resource(broker, resource="public.txt"):

    return broker.execute(
        ExecutionRequest("file.read", resource)
    )


def assert_failure(result, outcome):

    assert result.executed is False
    assert result.output is None
    assert result.outcome == outcome


def test_success_outcome(broker_workspace):

    broker, _ = broker_workspace

    result = read_resource(broker)

    assert result.executed is True
    assert result.outcome == "success"
    assert result.output == "Approved content"


def test_missing_file_operational_failure(
    broker_workspace,
):

    broker, _ = broker_workspace

    result = read_resource(broker, "missing.txt")

    assert_failure(result, "operational_failure")


def test_disabled_execution_operational_failure():

    broker = ExecutionBroker()

    result = read_resource(broker)

    assert_failure(result, "operational_failure")


def test_path_traversal_security_violation(
    broker_workspace,
):

    broker, _ = broker_workspace

    result = read_resource(broker, "../secret.txt")

    assert_failure(result, "security_violation")


def test_unsupported_action_security_violation(
    broker_workspace,
):

    broker, _ = broker_workspace

    result = broker.execute(
        ExecutionRequest("shell.exec", "/bin/bash")
    )

    assert_failure(result, "security_violation")


def test_unsupported_arguments_security_violation(
    broker_workspace,
):

    broker, _ = broker_workspace

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "public.txt",
            {"unexpected": True},
        )
    )

    assert_failure(result, "security_violation")


def test_symlink_security_violation(
    broker_workspace,
):

    broker, workspace = broker_workspace

    (workspace / "link.txt").symlink_to(
        workspace / "public.txt"
    )

    result = read_resource(broker, "link.txt")

    assert_failure(result, "security_violation")


def test_hardlink_security_violation(
    broker_workspace,
):

    broker, workspace = broker_workspace

    os.link(
        workspace / "public.txt",
        workspace / "hardlink.txt",
    )

    result = read_resource(broker, "hardlink.txt")

    assert_failure(result, "security_violation")


def test_unsafe_permissions_security_violation(
    broker_workspace,
):

    broker, workspace = broker_workspace

    (workspace / "public.txt").chmod(0o666)

    result = read_resource(broker)

    assert_failure(result, "security_violation")


def test_invalid_encoding_operational_failure(
    broker_workspace,
):

    broker, workspace = broker_workspace

    (workspace / "public.txt").write_bytes(
        b"\xff\xfe\x80"
    )

    result = read_resource(broker)

    assert_failure(result, "operational_failure")


def test_missing_security_feature_operational_failure(
    broker_workspace,
    monkeypatch,
):

    broker, _ = broker_workspace

    monkeypatch.delattr(os, "O_NOFOLLOW")

    result = read_resource(broker)

    assert_failure(result, "operational_failure")


def test_io_error_operational_failure(
    broker_workspace,
    monkeypatch,
):

    broker, _ = broker_workspace

    def failed_read(*args, **kwargs):
        raise OSError(errno.EIO, "Internal I/O failure")

    monkeypatch.setattr(os, "read", failed_read)

    result = read_resource(broker)

    assert_failure(result, "operational_failure")


def test_permission_error_security_violation(
    broker_workspace,
    monkeypatch,
):

    broker, _ = broker_workspace

    def denied(*args, **kwargs):
        raise PermissionError(
            errno.EACCES,
            "Internal permission error",
        )

    monkeypatch.setattr(
        broker,
        "_open_workspace",
        denied,
    )

    result = read_resource(broker)

    assert_failure(result, "security_violation")


def test_unknown_os_error_security_violation(
    broker_workspace,
    monkeypatch,
):

    broker, _ = broker_workspace

    def failed_read(*args, **kwargs):
        raise OSError(errno.EINVAL, "Unexpected error")

    monkeypatch.setattr(os, "read", failed_read)

    result = read_resource(broker)

    assert_failure(result, "security_violation")


def test_file_size_limit_security_violation(
    broker_workspace,
):

    broker, workspace = broker_workspace

    (workspace / "public.txt").write_bytes(
        b"x" * (broker.MAX_FILE_BYTES + 1)
    )

    result = read_resource(broker)

    assert_failure(result, "security_violation")


def test_changed_resource_security_violation(
    broker_workspace,
    monkeypatch,
):

    broker, workspace = broker_workspace

    original_read = os.read
    changed = False

    def changing_read(fd, size):

        nonlocal changed

        if not changed:
            changed = True

            with (workspace / "public.txt").open("ab") as f:
                f.write(b" changed")

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", changing_read)

    result = read_resource(broker)

    assert changed
    assert_failure(result, "security_violation")
