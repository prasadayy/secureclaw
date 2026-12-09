"""Phase 12C advanced filesystem security tests."""

import os
import errno

from pathlib import Path

import pytest

from secureclaw.execution import (
    ExecutionBroker,
    ExecutionRequest,
)


@pytest.fixture
def secured_workspace(tmp_path):

    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)

    target = workspace / "public.txt"
    target.write_text("Approved content", encoding="utf-8")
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


def assert_denied(result):

    assert result.executed is False
    assert result.output is None


def test_workspace_root_symlink(secured_workspace):

    _, workspace = secured_workspace

    link = workspace.parent / "linked"
    link.symlink_to(workspace, target_is_directory=True)

    broker = ExecutionBroker(link, enabled=True)

    assert_denied(read_resource(broker))


def test_workspace_ancestor_symlink(secured_workspace):

    _, workspace = secured_workspace

    link = workspace.parent / "ancestor"
    link.symlink_to(
        workspace.parent,
        target_is_directory=True,
    )

    broker = ExecutionBroker(
        link / "workspace",
        enabled=True,
    )

    assert_denied(read_resource(broker))


def test_missing_workspace(tmp_path):

    broker = ExecutionBroker(
        tmp_path / "missing",
        enabled=True,
    )

    assert_denied(read_resource(broker))


def test_workspace_is_file(tmp_path):

    target = tmp_path / "not-directory"
    target.write_text("Test")

    broker = ExecutionBroker(target, enabled=True)

    assert_denied(read_resource(broker))


def test_world_writable_workspace(secured_workspace):

    broker, workspace = secured_workspace

    workspace.chmod(0o777)

    assert_denied(read_resource(broker))


def test_group_writable_workspace(secured_workspace):

    broker, workspace = secured_workspace

    workspace.chmod(0o770)

    assert_denied(read_resource(broker))


def test_unsafe_nested_directory(secured_workspace):

    broker, workspace = secured_workspace

    nested = workspace / "reports"
    nested.mkdir()
    nested.chmod(0o777)

    (nested / "report.txt").write_text("Test")

    assert_denied(
        read_resource(broker, "reports/report.txt")
    )


def test_world_writable_file(secured_workspace):

    broker, workspace = secured_workspace

    (workspace / "public.txt").chmod(0o666)

    assert_denied(read_resource(broker))


@pytest.mark.parametrize(
    "resource",
    [
        "./public.txt",
        "reports/./public.txt",
        "reports//public.txt",
        "public.txt/",
        "reports\\public.txt",
        "public\n.txt",
        "public\t.txt",
        "public\x7f.txt",
        "/".join(["folder"] * 32 + ["public.txt"]),
    ],
)
def test_malformed_resource(
    secured_workspace,
    resource,
):

    broker, _ = secured_workspace

    result = read_resource(broker, resource)

    assert_denied(result)
    assert result.reason == "unsafe resource path"


def test_disabled_broker_never_opens_file(
    secured_workspace,
    monkeypatch,
):

    _, workspace = secured_workspace

    broker = ExecutionBroker(
        workspace=workspace,
        enabled=False,
    )

    def forbidden_open(*args, **kwargs):
        pytest.fail("Disabled broker opened a file")

    monkeypatch.setattr(os, "open", forbidden_open)

    result = read_resource(broker)

    assert_denied(result)
    assert result.reason == "execution not enabled"


def test_missing_security_flag(
    secured_workspace,
    monkeypatch,
):

    broker, _ = secured_workspace

    monkeypatch.delattr(os, "O_NOFOLLOW")

    result = read_resource(broker)

    assert_denied(result)
    assert result.reason == "filesystem security unavailable"


def test_filesystem_permission_error(
    secured_workspace,
    monkeypatch,
):

    broker, _ = secured_workspace

    def denied(*args, **kwargs):
        raise PermissionError(
            errno.EACCES,
            "Sensitive internal path",
        )

    monkeypatch.setattr(
        broker,
        "_open_workspace",
        denied,
    )

    result = read_resource(broker)

    assert_denied(result)
    assert result.reason == "filesystem access denied"
    assert "Sensitive" not in result.reason


def test_file_growth_during_read(
    secured_workspace,
    monkeypatch,
):

    broker, workspace = secured_workspace

    target = workspace / "public.txt"
    original_read = os.read

    changed = False

    def growing_read(fd, size):

        nonlocal changed

        if not changed:
            changed = True

            with target.open("ab") as stream:
                stream.write(
                    b"x" * broker.MAX_FILE_BYTES
                )

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", growing_read)

    result = read_resource(broker)

    assert changed
    assert_denied(result)
    assert result.reason == "file size limit exceeded"


def test_file_changed_during_read(
    secured_workspace,
    monkeypatch,
):

    broker, workspace = secured_workspace

    target = workspace / "public.txt"
    original_read = os.read

    changed = False

    def changing_read(fd, size):

        nonlocal changed

        if not changed:
            changed = True

            with target.open("ab") as stream:
                stream.write(b" changed")

        return original_read(fd, size)

    monkeypatch.setattr(os, "read", changing_read)

    result = read_resource(broker)

    assert changed
    assert_denied(result)
    assert result.reason == "resource changed"


def test_file_descriptor_cleanup_success(
    secured_workspace,
):

    broker, _ = secured_workspace

    fd_directory = Path("/proc/self/fd")

    before = len(list(fd_directory.iterdir()))

    for _ in range(100):
        assert read_resource(broker).executed

    after = len(list(fd_directory.iterdir()))

    assert after == before


def test_file_descriptor_cleanup_failure(
    secured_workspace,
):

    broker, _ = secured_workspace

    fd_directory = Path("/proc/self/fd")

    before = len(list(fd_directory.iterdir()))

    for _ in range(100):
        assert_denied(
            read_resource(broker, "missing.txt")
        )

    after = len(list(fd_directory.iterdir()))

    assert after == before


def test_special_file_rejected_before_read(
    secured_workspace,
    monkeypatch,
):

    broker, workspace = secured_workspace

    os.mkfifo(workspace / "pipe")

    def forbidden_read(*args, **kwargs):
        pytest.fail("Special file was read")

    monkeypatch.setattr(os, "read", forbidden_read)

    result = read_resource(broker, "pipe")

    assert_denied(result)
    assert result.reason == "not a regular file"


def test_read_error_descriptor_cleanup(
    secured_workspace,
    monkeypatch,
):

    broker, _ = secured_workspace

    fd_directory = Path("/proc/self/fd")

    def failed_read(*args, **kwargs):
        raise OSError(errno.EIO, "Read failed")

    monkeypatch.setattr(os, "read", failed_read)

    before = len(list(fd_directory.iterdir()))

    result = read_resource(broker)

    after = len(list(fd_directory.iterdir()))

    assert_denied(result)
    assert result.reason == "filesystem access denied"
    assert before == after
