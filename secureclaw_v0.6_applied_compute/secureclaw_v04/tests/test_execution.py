
"""Phase 12A execution broker security tests."""

import pytest

from secureclaw.execution import (
    ExecutionBroker,
    ExecutionRequest,
    ExecutionResult,
)


def test_broker_supported_actions():

    broker = ExecutionBroker()

    assert broker.supported_actions() == (
        "file.read",
    )


def test_broker_recognizes_file_read():

    broker = ExecutionBroker()

    assert broker.supports("file.read") is True


def test_broker_execution_disabled():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource="public.txt",
        )
    )

    assert isinstance(result, ExecutionResult)
    assert result.executed is False
    assert result.reason == "execution not enabled"
    assert result.output is None


def test_broker_rejects_shell():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="shell.exec",
            resource="/bin/bash",
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"


def test_broker_rejects_network():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="network.connect",
            resource="https://example.com",
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"


def test_broker_rejects_file_write():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.write",
            resource="public.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"


def test_broker_rejects_python_execution():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="python.exec",
            resource="print(123)",
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"


def test_broker_rejects_empty_action():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="",
            resource="public.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "invalid action"


def test_broker_rejects_empty_resource():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource="",
        )
    )

    assert result.executed is False
    assert result.reason == "invalid resource"


def test_broker_rejects_null_byte():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource="public.txt\x00",
        )
    )

    assert result.executed is False
    assert result.reason == "invalid resource"


def test_broker_rejects_oversized_resource():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource="a" * 1025,
        )
    )

    assert result.executed is False
    assert result.reason == "invalid resource"


def test_broker_rejects_unsupported_arguments():

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource="public.txt",
            arguments={
                "command": "unexpected command",
            },
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported arguments"


def test_broker_rejects_invalid_request_type():

    broker = ExecutionBroker()

    with pytest.raises(TypeError):

        broker.execute({
            "action": "file.read",
            "resource": "public.txt",
        })


def test_broker_does_not_read_file(tmp_path):

    target = tmp_path / "secret.txt"

    target.write_text("confidential test content")

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.read",
            resource=str(target),
        )
    )

    assert result.executed is False
    assert result.output is None

    assert target.read_text() == (
        "confidential test content"
    )


def test_broker_does_not_create_file(tmp_path):

    target = tmp_path / "unauthorized.txt"

    broker = ExecutionBroker()

    result = broker.execute(
        ExecutionRequest(
            action="file.write",
            resource=str(target),
            arguments={"content": "unauthorized"},
        )
    )

    assert result.executed is False
    assert target.exists() is False


# =====================================================
# PHASE 12B: RESTRICTED FILE EXECUTION
# =====================================================

import os


@pytest.fixture
def workspace_broker(tmp_path):

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    (workspace / "public.txt").write_text(
        "Approved workspace content",
        encoding="utf-8",
    )

    broker = ExecutionBroker(
        workspace=workspace,
        enabled=True,
    )

    return broker, workspace


def test_phase12b_read_approved_file(workspace_broker):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "public.txt",
        )
    )

    assert result.executed is True
    assert result.reason == "file read completed"
    assert result.output == "Approved workspace content"


def test_phase12b_workspace_disabled_by_default(
    workspace_broker,
):

    _, workspace = workspace_broker

    broker = ExecutionBroker(
        workspace=workspace,
    )

    result = broker.execute(
        ExecutionRequest("file.read", "public.txt")
    )

    assert result.executed is False
    assert result.reason == "execution not enabled"


def test_phase12b_workspace_required():

    with pytest.raises(ValueError):

        ExecutionBroker(enabled=True)


def test_phase12b_invalid_enabled_setting():

    with pytest.raises(ValueError):

        ExecutionBroker(enabled="true")


def test_phase12b_nested_file(workspace_broker):

    broker, workspace = workspace_broker

    nested = workspace / "reports"
    nested.mkdir()

    (nested / "report.txt").write_text(
        "Security report",
        encoding="utf-8",
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "reports/report.txt",
        )
    )

    assert result.executed is True
    assert result.output == "Security report"


def test_phase12b_missing_file(workspace_broker):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "missing.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "resource not found"
    assert result.output is None


def test_phase12b_absolute_path(workspace_broker):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            str(workspace / "public.txt"),
        )
    )

    assert result.executed is False
    assert result.reason == "unsafe resource path"


def test_phase12b_parent_traversal(workspace_broker):

    broker, workspace = workspace_broker

    outside = workspace.parent / "secret.txt"

    outside.write_text("Private test content")

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "../secret.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "unsafe resource path"
    assert result.output is None


def test_phase12b_nested_traversal(workspace_broker):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "reports/../../secret.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "unsafe resource path"


def test_phase12b_file_symlink(workspace_broker):

    broker, workspace = workspace_broker

    outside = workspace.parent / "secret.txt"

    outside.write_text("Private test content")

    (workspace / "link.txt").symlink_to(outside)

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "link.txt",
        )
    )

    assert result.executed is False
    assert result.output is None


def test_phase12b_directory_symlink(workspace_broker):

    broker, workspace = workspace_broker

    outside = workspace.parent / "private"
    outside.mkdir()

    (outside / "secret.txt").write_text(
        "Private test content"
    )

    (workspace / "linked").symlink_to(
        outside,
        target_is_directory=True,
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "linked/secret.txt",
        )
    )

    assert result.executed is False
    assert result.output is None


def test_phase12b_directory_not_regular_file(
    workspace_broker,
):

    broker, workspace = workspace_broker

    (workspace / "folder").mkdir()

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "folder",
        )
    )

    assert result.executed is False
    assert result.reason == "not a regular file"


def test_phase12b_fifo_rejected(workspace_broker):

    broker, workspace = workspace_broker

    os.mkfifo(workspace / "pipe")

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "pipe",
        )
    )

    assert result.executed is False
    assert result.reason == "not a regular file"


def test_phase12b_hard_link_rejected(workspace_broker):

    broker, workspace = workspace_broker

    outside = workspace.parent / "secret.txt"
    outside.write_text("Private test content")

    os.link(
        outside,
        workspace / "hardlink.txt",
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "hardlink.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "hard-linked file rejected"


def test_phase12b_oversized_file(workspace_broker):

    broker, workspace = workspace_broker

    (workspace / "large.txt").write_bytes(
        b"x" * (broker.MAX_FILE_BYTES + 1)
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "large.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "file size limit exceeded"
    assert result.output is None


def test_phase12b_exact_file_size_limit(
    workspace_broker,
):

    broker, workspace = workspace_broker

    (workspace / "limit.txt").write_bytes(
        b"x" * broker.MAX_FILE_BYTES
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "limit.txt",
        )
    )

    assert result.executed is True

    assert len(result.output.encode("utf-8")) == (
        broker.MAX_FILE_BYTES
    )


def test_phase12b_invalid_utf8(workspace_broker):

    broker, workspace = workspace_broker

    (workspace / "binary.txt").write_bytes(
        b"\xff\xfe\x80"
    )

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "binary.txt",
        )
    )

    assert result.executed is False
    assert result.reason == "invalid text encoding"


def test_phase12b_empty_file(workspace_broker):

    broker, workspace = workspace_broker

    (workspace / "empty.txt").touch()

    result = broker.execute(
        ExecutionRequest(
            "file.read",
            "empty.txt",
        )
    )

    assert result.executed is True
    assert result.output == ""


def test_phase12b_write_still_disabled(
    workspace_broker,
):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "file.write",
            "new.txt",
            {"content": "unauthorized"},
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"
    assert not (workspace / "new.txt").exists()


def test_phase12b_shell_still_disabled(
    workspace_broker,
):

    broker, workspace = workspace_broker

    result = broker.execute(
        ExecutionRequest(
            "shell.exec",
            "/bin/bash",
        )
    )

    assert result.executed is False
    assert result.reason == "unsupported action"
