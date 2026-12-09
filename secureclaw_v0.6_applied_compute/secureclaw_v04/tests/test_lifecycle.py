import os
import json
import secrets
import sqlite3

import pytest

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization

from secureclaw.core import Registry
from secureclaw.security_state import SecurityState
from secureclaw.service import (
    AppState,
    WorkflowHistoryStore,
    create_app,
)


@pytest.fixture
def lifecycle_home(tmp_path):
    home = tmp_path / "secureclaw"
    home.mkdir()

    (home / "models").mkdir()

    private = Ed25519PrivateKey.generate()

    (home / "signer.pub").write_bytes(
        private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    )

    (home / "identity.key").write_text(
        secrets.token_hex(32)
    )

    (home / "policy.json").write_text(
        json.dumps({"agents": {}})
    )

    (home / "execution.json").write_text(
        json.dumps({"enabled": False})
    )

    return home


def assert_connection_closed(connection):
    with pytest.raises(
        sqlite3.ProgrammingError,
        match="closed database",
    ):
        connection.execute("SELECT 1")


def track_connections(monkeypatch):
    connections = []
    original_connect = sqlite3.connect

    def tracked_connect(*args, **kwargs):
        connection = original_connect(
            *args, **kwargs
        )
        connections.append(connection)
        return connection

    monkeypatch.setattr(
        sqlite3,
        "connect",
        tracked_connect,
    )

    return connections


def test_registry_connection_closed(tmp_path):
    registry = Registry(
        tmp_path / "registry.sqlite"
    )

    connection = registry.db

    registry.close()

    assert_connection_closed(connection)


def test_workflow_history_connection_closed(tmp_path):
    store = WorkflowHistoryStore(
        tmp_path / "workflow_history.sqlite"
    )

    connection = store.db

    store.close()

    assert_connection_closed(connection)


def test_security_state_connection_closed(tmp_path):
    state = SecurityState(
        tmp_path / "security_state.sqlite"
    )

    connection = state.db

    state.close()

    assert_connection_closed(connection)


def test_application_shutdown_closes_databases(
    lifecycle_home,
    monkeypatch,
):
    connections = track_connections(monkeypatch)

    with TestClient(
        create_app(lifecycle_home)
    ):
        assert len(connections) == 3

        for connection in connections:
            assert connection.execute(
                "SELECT 1"
            ).fetchone() == (1,)

    for connection in connections:
        assert_connection_closed(connection)


def test_initialization_failure_closes_databases(
    lifecycle_home,
    monkeypatch,
):
    connections = track_connections(monkeypatch)

    (lifecycle_home / "execution.json").write_text(
        json.dumps({"enabled": "invalid"})
    )

    with pytest.raises(ValueError):
        create_app(lifecycle_home)

    assert len(connections) == 3

    for connection in connections:
        assert_connection_closed(connection)


def test_repeated_application_creation_no_fd_leak(
    lifecycle_home,
):
    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("Linux descriptor inspection required")

    # Warm up the application and test client.
    with TestClient(
        create_app(lifecycle_home)
    ):
        pass

    before = len(os.listdir("/proc/self/fd"))

    for _ in range(30):
        with TestClient(
            create_app(lifecycle_home)
        ):
            pass

    after = len(os.listdir("/proc/self/fd"))

    assert after <= before + 3, (
        f"File descriptor accumulation: "
        f"before={before}, after={after}"
    )


def test_application_cleanup_is_idempotent(
    lifecycle_home,
):
    state = AppState(lifecycle_home)

    connections = [
        state.registry.db,
        state.workflow_history.db,
        state.security_state.db,
    ]

    state.close()
    state.close()

    assert state.registry is None
    assert state.workflow_history is None
    assert state.security_state is None

    for connection in connections:
        assert_connection_closed(connection)


def test_exceptional_shutdown_closes_databases(
    lifecycle_home,
    monkeypatch,
):
    connections = track_connections(monkeypatch)

    with pytest.raises(
        RuntimeError,
        match="simulated application failure",
    ):
        with TestClient(
            create_app(lifecycle_home)
        ):
            raise RuntimeError(
                "simulated application failure"
            )

    assert len(connections) == 3

    for connection in connections:
        assert_connection_closed(connection)
