
import json
import secrets
import pytest

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization

from secureclaw.core import (
    Registry,
    Identity,
    Audit,
    digest,
    sign_manifest,
)
from secureclaw.service import create_app


@pytest.fixture
def api(tmp_path):
    # Create an isolated testing environment.
    home = tmp_path / "secureclaw"
    home.mkdir()

    models = home / "models"
    models.mkdir()

    model_file = models / "demo.gguf"
    model_file.write_bytes(b"approved test model")

    # Generate temporary signing keys.
    private = Ed25519PrivateKey.generate()
    public = private.public_key()

    (home / "signer.pub").write_bytes(
        public.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    )

    # Generate an identity secret.
    secret = secrets.token_bytes(32)
    (home / "identity.key").write_text(secret.hex())

    # Create and approve a signed model manifest.
    manifest = sign_manifest(
        {
            "model_id": "demo-model",
            "artifacts": {
                "demo.gguf": digest(model_file)
            },
            "format_version": 1,
        },
        private,
    )

    registry = Registry(home / "registry.sqlite")
    model_digest = registry.approve(
        manifest, public, models
    )
    registry.db.close()

    # Configure agent permissions.
    policy = {
        "agents": {
            "agent1": {
                "model_id": "demo-model",
                "model_digest": model_digest,
                "capabilities": {
                    "file.read": ["public.txt"],
                    "network.connect": [
                        "https://allowed.test"
                    ],
                },
            }
        }
    }

    (home / "policy.json").write_text(
        json.dumps(policy)
    )

    # Configure workflow supervisor.
    workflows = {
        "mode": "enforce",
        "threshold": 0.5,
        "workflows": {
            "inspect": {
                "tenant": "local",
                "agents": ["agent1"],
                "steps": [
                    {
                        "action": "file.read",
                        "resource": "public.txt",
                    }
                ],
                "forbidden_argument_keys": [
                    "shell",
                    "command",
                ],
            }
        },
    }

    (home / "workflows.json").write_text(
        json.dumps(workflows)
    )

    # Generate an agent token.
    identity = Identity(secret)
    token = identity.issue(
        "agent1",
        "demo-model",
        model_digest,
    )

    # Construct application on the test client's event loop.
    async def app(scope, receive, send):
        if not hasattr(app, "instance"):
            app.instance = create_app(home)

        await app.instance(scope, receive, send)

    with TestClient(app) as client:
        yield client, token, home


def auth_headers(token):
    return {
        "Authorization": f"Bearer {token}"
    }


# Original API proposal helper.
def propose(client, token, action, resource):
    return client.post(
        "/v1/propose",
        headers=auth_headers(token),
        json={
            "action": action,
            "resource": resource,
        },
    )


# Workflow-aware proposal helper.
def propose_workflow(
    client,
    token,
    action,
    resource,
    workflow="inspect",
    arguments=None,
):
    return client.post(
        "/v1/propose",
        headers=auth_headers(token),
        json={
            "action": action,
            "resource": resource,
            "workflow": workflow,
            "arguments": arguments or {},
        },
    )


# =====================================================
# ORIGINAL API TESTS
# =====================================================

def test_health_endpoint(api):
    client, token, home = api

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["audit_valid"] is True


def test_authorized_request(api):
    client, token, home = api

    response = propose(
        client, token, "file.read", "public.txt"
    )

    assert response.status_code == 200
    assert response.json()["allowed"] is True
    assert response.json()["reason"] == "approved"


def test_unauthorized_file(api):
    client, token, home = api

    response = propose(
        client, token, "file.read", "secret.txt"
    )

    assert response.status_code == 200
    assert response.json()["allowed"] is False
    assert response.json()["reason"] == "policy denied"


def test_unauthorized_shell(api):
    client, token, home = api

    response = propose(
        client, token, "shell.exec", "/bin/bash"
    )

    assert response.json()["allowed"] is False


def test_unauthorized_network(api):
    client, token, home = api

    response = propose(
        client,
        token,
        "network.post",
        "https://example.invalid",
    )

    assert response.json()["allowed"] is False


def test_invalid_token(api):
    client, token, home = api

    response = propose(
        client,
        "invalid-token",
        "file.read",
        "public.txt",
    )

    assert response.status_code == 401


def test_model_tampering(api):
    client, token, home = api

    model = home / "models" / "demo.gguf"
    model.write_bytes(b"modified test model")

    response = propose(
        client, token, "file.read", "public.txt"
    )

    assert response.json()["allowed"] is False
    assert "digest mismatch" in response.json()["reason"]


def test_agent_quarantine(api):
    client, token, home = api

    for attempt in range(3):
        response = propose(
            client, token, "shell.exec", "/bin/bash"
        )

        assert response.json()["allowed"] is False
        assert response.json()["quarantined"] == (
            attempt == 2
        )

    response = propose(
        client, token, "file.read", "public.txt"
    )

    assert response.json()["allowed"] is False
    assert response.json()["quarantined"] is True
    assert response.json()["reason"] == "quarantined"


def test_audit_logging(api):
    client, token, home = api

    propose(client, token, "file.read", "public.txt")
    propose(client, token, "file.read", "secret.txt")

    audit_file = home / "audit.jsonl"

    assert audit_file.exists()
    assert Audit(audit_file).verify() is True

    records = audit_file.read_text().splitlines()

    assert len(records) == 2
    assert json.loads(records[0])["event"]["allowed"] is True
    assert json.loads(records[1])["event"]["allowed"] is False


def test_audit_tampering(api):
    client, token, home = api

    propose(client, token, "file.read", "public.txt")

    audit_file = home / "audit.jsonl"

    assert Audit(audit_file).verify() is True

    original = audit_file.read_text()

    audit_file.write_text(
        original.replace("approved", "modified")
    )

    assert Audit(audit_file).verify() is False


# =====================================================
# NEW SUPERVISOR INTEGRATION TESTS
# =====================================================

def test_supervisor_approved_workflow(api):
    client, token, home = api

    response = propose_workflow(
        client, token, "file.read", "public.txt"
    )

    data = response.json()

    assert data["allowed"] is True
    assert data["reason"] == "authorized"
    assert data["supervisor"]["mode"] == "enforce"
    assert data["supervisor"]["evidence"] == [
        "baseline_match"
    ]


def test_supervisor_unexpected_transition(api):
    client, token, home = api

    response = propose_workflow(
        client,
        token,
        "network.connect",
        "https://allowed.test",
    )

    data = response.json()

    assert data["allowed"] is False
    assert data["reason"] == "supervisor_denied"
    assert data["supervisor"]["evidence"] == [
        "unexpected_transition"
    ]


def test_supervisor_unknown_workflow(api):
    client, token, home = api

    response = propose_workflow(
        client,
        token,
        "file.read",
        "public.txt",
        workflow="unknown",
    )

    data = response.json()

    assert data["allowed"] is False
    assert data["reason"] == "unknown workflow"


def test_supervisor_workflow_history(api):
    client, token, home = api

    # First request follows the approved workflow.
    first = propose_workflow(
        client,
        token,
        "file.read",
        "public.txt",
    )

    assert first.json()["allowed"] is True

    # Second request attempts to repeat a completed step.
    second = propose_workflow(
        client,
        token,
        "file.read",
        "public.txt",
    )

    data = second.json()

    assert data["allowed"] is False
    assert data["reason"] == "supervisor_denied"
    assert data["supervisor"]["evidence"] == [
        "workflow_complete"
    ]


def test_supervisor_shadow_mode_allows_deviation(api):
    client, token, home = api

    config_path = home / "workflows.json"
    config = json.loads(config_path.read_text())

    config["mode"] = "shadow"

    config_path.write_text(json.dumps(config))

    # Create a fresh app using the shadow configuration.
    app = create_app(home)

    with TestClient(app) as shadow_client:
        response = propose_workflow(
            shadow_client,
            token,
            "network.connect",
            "https://allowed.test",
        )

    data = response.json()

    assert data["allowed"] is True
    assert data["reason"] == "shadow_alert"
    assert data["supervisor"]["mode"] == "shadow"


def test_supervisor_shadow_mode_still_denies_policy(api):
    client, token, home = api

    config_path = home / "workflows.json"
    config = json.loads(config_path.read_text())

    config["mode"] = "shadow"
    config_path.write_text(json.dumps(config))

    app = create_app(home)

    with TestClient(app) as shadow_client:
        response = propose_workflow(
            shadow_client,
            token,
            "shell.exec",
            "/bin/bash",
        )

    data = response.json()

    assert data["allowed"] is False
    assert data["reason"] == "policy denied"


def test_shadow_deviation_does_not_advance_history(api):
    client, token, home = api

    config_path = home / "workflows.json"
    config = json.loads(config_path.read_text())

    config["mode"] = "shadow"
    config_path.write_text(json.dumps(config))

    app = create_app(home)

    with TestClient(app) as shadow_client:

        # Unexpected but policy-approved action.
        first = propose_workflow(
            shadow_client,
            token,
            "network.connect",
            "https://allowed.test",
        )

        assert first.json()["allowed"] is True
        assert first.json()["reason"] == "shadow_alert"

        # The approved workflow must still expect file.read.
        second = propose_workflow(
            shadow_client,
            token,
            "file.read",
            "public.txt",
        )

        assert second.json()["allowed"] is True
        assert second.json()["reason"] == "authorized"

def test_workflow_history_survives_restart(api):
    client, token, home = api

    # Complete the approved workflow step.
    first = propose_workflow(
        client,
        token,
        "file.read",
        "public.txt",
    )

    assert first.json()["allowed"] is True

    # Create a new application using the same database.
    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        # Previously completed step must remain completed.
        second = propose_workflow(
            restarted_client,
            token,
            "file.read",
            "public.txt",
        )

        data = second.json()

        assert data["allowed"] is False
        assert data["reason"] == "supervisor_denied"
        assert data["supervisor"]["evidence"] == [
            "workflow_complete"
        ]

# =====================================================
# PHASE 8: WORKFLOW SESSION MANAGEMENT TESTS
# =====================================================

def create_workflow_session(client, token, workflow="inspect"):
    return client.post(
        f"/v1/workflows/{workflow}/sessions",
        headers=auth_headers(token),
    )


def propose_in_session(
    client,
    token,
    session_id,
    action="file.read",
    resource="public.txt",
    workflow="inspect",
):
    return client.post(
        "/v1/propose",
        headers=auth_headers(token),
        json={
            "action": action,
            "resource": resource,
            "workflow": workflow,
            "session_id": session_id,
        },
    )


def test_create_workflow_session(api):
    client, token, home = api

    response = create_workflow_session(client, token)

    assert response.status_code == 200

    data = response.json()

    assert data["created"] is True
    assert data["workflow"] == "inspect"
    assert data["session_id"]


def test_separate_sessions_have_independent_history(api):
    client, token, home = api

    session_a = create_workflow_session(
        client, token
    ).json()["session_id"]

    session_b = create_workflow_session(
        client, token
    ).json()["session_id"]

    assert session_a != session_b

    # Complete Session A.
    first_a = propose_in_session(
        client, token, session_a
    )

    assert first_a.json()["allowed"] is True

    # Repeating in Session A must fail.
    second_a = propose_in_session(
        client, token, session_a
    )

    assert second_a.json()["allowed"] is False
    assert second_a.json()["supervisor"]["evidence"] == [
        "workflow_complete"
    ]

    # Session B has independent history.
    first_b = propose_in_session(
        client, token, session_b
    )

    assert first_b.json()["allowed"] is True


def test_session_history_survives_restart(api):
    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    first = propose_in_session(
        client, token, session_id
    )

    assert first.json()["allowed"] is True

    # Recreate the application using the same database.
    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        second = propose_in_session(
            restarted_client,
            token,
            session_id,
        )

        data = second.json()

        assert data["allowed"] is False
        assert data["reason"] == "supervisor_denied"
        assert data["supervisor"]["evidence"] == [
            "workflow_complete"
        ]


def test_agent_cannot_use_another_agents_session(api):
    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    # Give agent2 its own policy and workflow authorization.
    policy_path = home / "policy.json"
    policy = json.loads(policy_path.read_text())

    policy["agents"]["agent2"] = dict(
        policy["agents"]["agent1"]
    )

    policy_path.write_text(json.dumps(policy))

    workflow_path = home / "workflows.json"
    workflows = json.loads(workflow_path.read_text())

    workflows["workflows"]["inspect"]["agents"].append(
        "agent2"
    )

    workflow_path.write_text(json.dumps(workflows))

    secret = bytes.fromhex(
        (home / "identity.key").read_text().strip()
    )

    agent2_token = Identity(secret).issue(
        "agent2",
        "demo-model",
        policy["agents"]["agent2"]["model_digest"],
    )

    # Use a fresh application with the updated configuration.
    app = create_app(home)

    with TestClient(app) as agent2_client:
        response = propose_in_session(
            agent2_client,
            agent2_token,
            session_id,
        )

    data = response.json()

    assert data["allowed"] is False
    assert data["reason"] == "workflow session not found"


def test_list_workflow_sessions(api):
    client, token, home = api

    session_a = create_workflow_session(
        client, token
    ).json()["session_id"]

    session_b = create_workflow_session(
        client, token
    ).json()["session_id"]

    response = client.get(
        "/v1/workflows/inspect/sessions",
        headers=auth_headers(token),
    )

    assert response.status_code == 200

    session_ids = {
        item["session_id"]
        for item in response.json()["sessions"]
    }

    assert session_a in session_ids
    assert session_b in session_ids

# =====================================================
# PHASE 9: PERSISTENT QUARANTINE API TESTS
# =====================================================

def test_api_quarantine_survives_restart(api):

    client, token, home = api

    for _ in range(3):

        response = propose(
            client,
            token,
            "shell.exec",
            "/bin/bash",
        )

    assert response.json()["quarantined"] is True

    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        response = propose(
            restarted_client,
            token,
            "file.read",
            "public.txt",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["quarantined"] is True
        assert data["reason"] == "quarantined"


def test_api_violation_count_survives_restart(api):

    client, token, home = api

    for _ in range(2):

        response = propose(
            client,
            token,
            "shell.exec",
            "/bin/bash",
        )

        assert response.json()["quarantined"] is False

    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        response = propose(
            restarted_client,
            token,
            "shell.exec",
            "/bin/bash",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["quarantined"] is True


def test_quarantined_agent_cannot_create_session(api):

    client, token, home = api

    for _ in range(3):

        propose(
            client,
            token,
            "shell.exec",
            "/bin/bash",
        )

    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        response = create_workflow_session(
            restarted_client,
            token,
        )

        assert response.status_code == 403
        assert response.json()["detail"] == "quarantined"


def test_quarantined_agent_cannot_list_sessions(api):

    client, token, home = api

    for _ in range(3):

        propose(
            client,
            token,
            "shell.exec",
            "/bin/bash",
        )

    restarted_app = create_app(home)

    with TestClient(restarted_app) as restarted_client:

        response = restarted_client.get(
            "/v1/workflows/inspect/sessions",
            headers=auth_headers(token),
        )

        assert response.status_code == 403
        assert response.json()["detail"] == "quarantined"

# =====================================================
# PHASE 10: MANDATORY WORKFLOW ENFORCEMENT
# =====================================================


def configure_workflow_enforcement(home, **settings):

    path = home / "workflows.json"

    config = json.loads(path.read_text())

    config.update(settings)

    path.write_text(
        json.dumps(config, indent=2)
    )


def enable_strict_workflows(home):

    configure_workflow_enforcement(
        home,
        require_workflow=True,
        require_session=True,
    )


def test_strict_workflow_required(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        response = propose(
            strict_client,
            token,
            "file.read",
            "public.txt",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["reason"] == "workflow required"


def test_strict_session_required(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        response = propose_workflow(
            strict_client,
            token,
            "file.read",
            "public.txt",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["reason"] == "workflow session required"


def test_strict_valid_workflow_session(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        session = create_workflow_session(
            strict_client,
            token,
        )

        assert session.status_code == 200

        session_id = session.json()["session_id"]

        response = propose_in_session(
            strict_client,
            token,
            session_id,
        )

        data = response.json()

        assert data["allowed"] is True
        assert data["session_id"] == session_id
        assert "supervisor" in data


def test_strict_invalid_session(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        response = propose_in_session(
            strict_client,
            token,
            "invalid-session-id",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["reason"] == "workflow session not found"


def test_strict_unknown_workflow(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        response = propose_in_session(
            strict_client,
            token,
            "invalid-session-id",
            workflow="unknown-workflow",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["reason"] == "unknown workflow"


def test_strict_policy_still_denies(api):

    client, token, home = api

    enable_strict_workflows(home)

    with TestClient(create_app(home)) as strict_client:

        session = create_workflow_session(
            strict_client,
            token,
        )

        session_id = session.json()["session_id"]

        response = propose_in_session(
            strict_client,
            token,
            session_id,
            action="shell.exec",
            resource="/bin/bash",
        )

        data = response.json()

        assert data["allowed"] is False
        assert data["reason"] == "policy denied"


def test_explicit_legacy_mode(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        require_workflow=False,
        require_session=False,
    )

    with TestClient(create_app(home)) as legacy_client:

        response = propose(
            legacy_client,
            token,
            "file.read",
            "public.txt",
        )

        assert response.json()["allowed"] is True


def test_workflow_required_default_session_allowed(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        require_workflow=True,
        require_session=False,
    )

    with TestClient(create_app(home)) as strict_client:

        response = propose_workflow(
            strict_client,
            token,
            "file.read",
            "public.txt",
        )

        assert response.json()["allowed"] is True


def test_invalid_workflow_setting(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        require_workflow="true",
    )

    with pytest.raises(
        ValueError,
        match="require_workflow must be a boolean",
    ):
        create_app(home)


def test_invalid_session_setting(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        require_session=1,
    )

    with pytest.raises(
        ValueError,
        match="require_session must be a boolean",
    ):
        create_app(home)


def test_session_requires_workflow_enforcement(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        require_workflow=False,
        require_session=True,
    )

    with pytest.raises(
        ValueError,
        match="require_session requires require_workflow",
    ):
        create_app(home)


def test_mandatory_workflows_reject_shadow_mode(api):

    client, token, home = api

    configure_workflow_enforcement(
        home,
        mode="shadow",
        require_workflow=True,
        require_session=True,
    )

    with pytest.raises(
        ValueError,
        match="mandatory workflows require enforce mode",
    ):
        create_app(home)

# =====================================================
# PHASE 11A: SECURE BEARER AUTHENTICATION
# =====================================================


def test_bearer_proposal_authorized(api):

    client, token, home = api

    response = client.post(
        "/v1/propose",
        headers=auth_headers(token),
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 200
    assert response.json()["allowed"] is True


def test_missing_authorization_header(api):

    client, token, home = api

    response = client.post(
        "/v1/propose",
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 401

    assert response.headers[
        "WWW-Authenticate"
    ] == "Bearer"


def test_invalid_authorization_scheme(api):

    client, token, home = api

    response = client.post(
        "/v1/propose",
        headers={
            "Authorization": f"Basic {token}"
        },
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 401


def test_empty_bearer_token(api):

    client, token, home = api

    response = client.post(
        "/v1/propose",
        headers={
            "Authorization": "Bearer"
        },
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 401


def test_body_token_no_longer_authenticates(api):

    client, token, home = api

    response = client.post(
        "/v1/propose",
        json={
            "token": token,
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 401


def test_query_token_no_longer_authenticates(api):

    client, token, home = api

    response = client.get(
        "/v1/workflows/inspect/sessions",
        params={"token": token},
    )

    assert response.status_code == 401


def test_session_creation_requires_bearer(api):

    client, token, home = api

    response = client.post(
        "/v1/workflows/inspect/sessions",
        json={"token": token},
    )

    assert response.status_code == 401


def test_session_listing_requires_bearer(api):

    client, token, home = api

    response = client.get(
        "/v1/workflows/inspect/sessions"
    )

    assert response.status_code == 401


def test_tampered_bearer_token(api):

    client, token, home = api

    replacement = (
        "0" if token[-1] != "0" else "1"
    )

    tampered = token[:-1] + replacement

    response = propose(
        client,
        tampered,
        "file.read",
        "public.txt",
    )

    assert response.status_code == 401


def test_bearer_token_not_written_to_audit(api):

    client, token, home = api

    response = propose(
        client,
        token,
        "file.read",
        "public.txt",
    )

    assert response.json()["allowed"] is True

    audit_content = (
        home / "audit.jsonl"
    ).read_text()

    assert token not in audit_content


# =====================================================
# PHASE 11B: PERSISTENT SESSION BINDING
# =====================================================

import sqlite3
from contextlib import contextmanager, closing


@contextmanager
def managed_test_connection(*args, **kwargs):
    with closing(sqlite3.connect(*args, **kwargs)) as db:
        with db:
            yield db


from secureclaw.supervisor import WorkflowBaseline


def test_session_stores_model_digest(api):

    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    policy = json.loads(
        (home / "policy.json").read_text()
    )

    expected = policy["agents"]["agent1"]["model_digest"]

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        row = db.execute(
            "SELECT model_digest FROM workflow_sessions "
            "WHERE session_id = ?",
            (session_id,),
        ).fetchone()

    assert row == (expected,)


def test_session_stores_baseline_digest(api):

    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    config = json.loads(
        (home / "workflows.json").read_text()
    )

    expected = WorkflowBaseline(config).digest

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        row = db.execute(
            "SELECT baseline_digest FROM workflow_sessions "
            "WHERE session_id = ?",
            (session_id,),
        ).fetchone()

    assert row == (expected,)


def test_session_model_binding_mismatch(api):

    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        db.execute(
            "UPDATE workflow_sessions "
            "SET model_digest = ? "
            "WHERE session_id = ?",
            ("0" * 64, session_id),
        )

    response = propose_in_session(
        client, token, session_id
    )

    assert response.json()["allowed"] is False
    assert response.json()["reason"] == (
        "workflow session not found"
    )


def test_session_rejected_after_baseline_change(api):

    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    path = home / "workflows.json"
    config = json.loads(path.read_text())

    config["workflows"]["inspect"][
        "forbidden_argument_keys"
    ].append("unsafe")

    path.write_text(json.dumps(config))

    with TestClient(create_app(home)) as new_client:

        response = propose_in_session(
            new_client, token, session_id
        )

    assert response.json()["allowed"] is False
    assert response.json()["reason"] == (
        "workflow session not found"
    )


def test_new_session_allowed_after_baseline_change(api):

    client, token, home = api

    old_session = create_workflow_session(
        client, token
    ).json()["session_id"]

    path = home / "workflows.json"
    config = json.loads(path.read_text())

    config["threshold"] = 0.7

    path.write_text(json.dumps(config))

    with TestClient(create_app(home)) as new_client:

        new_session = create_workflow_session(
            new_client, token
        ).json()["session_id"]

        assert new_session != old_session

        response = propose_in_session(
            new_client, token, new_session
        )

        assert response.json()["allowed"] is True


def test_stale_session_excluded_from_listing(api):

    client, token, home = api

    old_session = create_workflow_session(
        client, token
    ).json()["session_id"]

    path = home / "workflows.json"
    config = json.loads(path.read_text())

    config["threshold"] = 0.7

    path.write_text(json.dumps(config))

    with TestClient(create_app(home)) as new_client:

        new_session = create_workflow_session(
            new_client, token
        ).json()["session_id"]

        response = new_client.get(
            "/v1/workflows/inspect/sessions",
            headers=auth_headers(token),
        )

        assert response.status_code == 200

        session_ids = {
            item["session_id"]
            for item in response.json()["sessions"]
        }

        assert old_session not in session_ids
        assert new_session in session_ids


def test_unbound_session_is_rejected(api):

    client, token, home = api

    session_id = create_workflow_session(
        client, token
    ).json()["session_id"]

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        db.execute(
            "UPDATE workflow_sessions "
            "SET model_digest = NULL, "
            "baseline_digest = NULL "
            "WHERE session_id = ?",
            (session_id,),
        )

    response = propose_in_session(
        client, token, session_id
    )

    assert response.json()["allowed"] is False
    assert response.json()["reason"] == (
        "workflow session not found"
    )


def test_default_session_isolated_by_baseline(api):

    client, token, home = api

    first = propose_workflow(
        client,
        token,
        "file.read",
        "public.txt",
    ).json()

    assert first["allowed"] is True

    path = home / "workflows.json"
    config = json.loads(path.read_text())

    config["threshold"] = 0.7

    path.write_text(json.dumps(config))

    with TestClient(create_app(home)) as new_client:

        second = propose_workflow(
            new_client,
            token,
            "file.read",
            "public.txt",
        ).json()

        assert second["allowed"] is True

        assert second["session_id"] != first["session_id"]

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        for session_id in (
            first["session_id"],
            second["session_id"],
        ):

            count = db.execute(
                "SELECT COUNT(*) "
                "FROM workflow_session_steps "
                "WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]

            assert count == 1



# =====================================================
# PHASE 11C: MIGRATION AND SECURITY VERIFICATION
# =====================================================

from secureclaw.service import WorkflowHistoryStore


def create_legacy_session_database(path):

    with managed_test_connection(path) as db:

        db.execute("""
            CREATE TABLE workflow_sessions (
                session_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                workflow TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0
            )
        """)

        db.execute("""
            CREATE TABLE workflow_session_steps (
                session_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                PRIMARY KEY (session_id, step_index),
                FOREIGN KEY (session_id)
                    REFERENCES workflow_sessions(session_id)
            )
        """)

        db.execute("""
            INSERT INTO workflow_sessions
            VALUES ('legacy-session', 'agent1',
                    'inspect', 1000, 0)
        """)

        db.execute("""
            INSERT INTO workflow_session_steps
            VALUES ('legacy-session', 0,
                    'file.read', 'public.txt')
        """)


def create_legacy_history_database(path):

    with managed_test_connection(path) as db:

        db.execute("""
            CREATE TABLE workflow_steps (
                agent_id TEXT NOT NULL,
                workflow TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                PRIMARY KEY (
                    agent_id, workflow, step_index
                )
            )
        """)

        db.execute("""
            INSERT INTO workflow_steps
            VALUES ('agent1', 'inspect', 0,
                    'file.read', 'public.txt')
        """)


def test_phase11c_old_session_schema_migration(tmp_path):

    path = tmp_path / "workflow_history.sqlite"

    create_legacy_session_database(path)

    store = WorkflowHistoryStore(path)

    try:

        columns = {
            row[1]
            for row in store.db.execute(
                "PRAGMA table_info(workflow_sessions)"
            )
        }

        assert "model_digest" in columns
        assert "baseline_digest" in columns

        row = store.db.execute("""
            SELECT agent_id, workflow,
                   model_digest, baseline_digest
            FROM workflow_sessions
            WHERE session_id = 'legacy-session'
        """).fetchone()

        assert row == (
            "agent1",
            "inspect",
            None,
            None,
        )

        assert store.get_history(
            "legacy-session"
        ) == [
            ("file.read", "public.txt")
        ]

    finally:

        store.db.close()


def test_phase11c_legacy_history_migration(tmp_path):

    path = tmp_path / "workflow_history.sqlite"

    create_legacy_history_database(path)

    store = WorkflowHistoryStore(path)

    try:

        session_id = store._default_session_id(
            "agent1", "inspect"
        )

        assert store.get_history(session_id) == [
            ("file.read", "public.txt")
        ]

        row = store.db.execute("""
            SELECT is_default,
                   model_digest,
                   baseline_digest
            FROM workflow_sessions
            WHERE session_id = ?
        """, (session_id,)).fetchone()

        assert row == (1, None, None)

        assert store.owns_session(
            session_id,
            "agent1",
            "inspect",
            "a" * 64,
            "b" * 64,
        ) is False

        original_count = store.db.execute(
            "SELECT COUNT(*) FROM workflow_steps"
        ).fetchone()[0]

        assert original_count == 1

    finally:

        store.db.close()


def test_phase11c_repeated_migration(tmp_path):

    path = tmp_path / "workflow_history.sqlite"

    create_legacy_history_database(path)

    for _ in range(3):

        store = WorkflowHistoryStore(path)

        try:

            session_count = store.db.execute(
                "SELECT COUNT(*) FROM workflow_sessions"
            ).fetchone()[0]

            step_count = store.db.execute(
                "SELECT COUNT(*) "
                "FROM workflow_session_steps"
            ).fetchone()[0]

            assert session_count == 1
            assert step_count == 1

            assert store.db.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0] == "ok"

            assert store.db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall() == []

        finally:

            store.db.close()


def test_phase11c_migrated_session_rejected(api):

    client, token, home = api

    # Use a separate legacy database and migrate it.
    legacy_path = home / "legacy_test.sqlite"

    create_legacy_session_database(legacy_path)

    store = WorkflowHistoryStore(legacy_path)

    try:

        # Copy the migrated legacy records into the
        # isolated API fixture database.
        with managed_test_connection(
            home / "workflow_history.sqlite"
        ) as db:

            db.execute("""
                INSERT INTO workflow_sessions (
                    session_id,
                    agent_id,
                    workflow,
                    created_at,
                    is_default,
                    model_digest,
                    baseline_digest
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, store.db.execute("""
                SELECT session_id,
                       agent_id,
                       workflow,
                       created_at,
                       is_default,
                       model_digest,
                       baseline_digest
                FROM workflow_sessions
                WHERE session_id = 'legacy-session'
            """).fetchone())

            db.execute("""
                INSERT INTO workflow_session_steps
                VALUES (?, ?, ?, ?)
            """, store.db.execute("""
                SELECT session_id,
                       step_index,
                       action,
                       resource
                FROM workflow_session_steps
                WHERE session_id = 'legacy-session'
            """).fetchone())

    finally:

        store.db.close()

    response = propose_in_session(
        client,
        token,
        "legacy-session",
    )

    assert response.status_code == 200
    assert response.json()["allowed"] is False

    assert response.json()["reason"] == (
        "workflow session not found"
    )

    listing = client.get(
        "/v1/workflows/inspect/sessions",
        headers=auth_headers(token),
    )

    assert listing.status_code == 200

    assert "legacy-session" not in {
        item["session_id"]
        for item in listing.json()["sessions"]
    }

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        count = db.execute("""
            SELECT COUNT(*)
            FROM workflow_session_steps
            WHERE session_id = 'legacy-session'
        """).fetchone()[0]

        assert count == 1

    # A newly authorized session must still work.
    created = create_workflow_session(client, token)

    assert created.status_code == 200

    new_session = created.json()["session_id"]

    assert propose_in_session(
        client, token, new_session
    ).json()["allowed"] is True


def test_phase11c_signed_model_replacement(api):

    client, old_token, home = api

    created = create_workflow_session(
        client, old_token
    )

    assert created.status_code == 200

    old_session = created.json()["session_id"]

    policy_path = home / "policy.json"

    policy = json.loads(policy_path.read_text())

    old_digest = policy["agents"]["agent1"][
        "model_digest"
    ]

    # Generate a replacement test signing key.
    private = Ed25519PrivateKey.generate()
    public = private.public_key()

    models = home / "models"
    model_file = models / "demo.gguf"

    model_file.write_bytes(
        b"new approved test model version"
    )

    manifest = sign_manifest(
        {
            "model_id": "demo-model",
            "artifacts": {
                "demo.gguf": digest(model_file)
            },
            "format_version": 1,
        },
        private,
    )

    registry = Registry(home / "registry.sqlite")

    try:

        new_digest = registry.approve(
            manifest, public, models
        )

        assert registry.validate(
            "demo-model", models, public
        ) == manifest

    finally:

        registry.db.close()

    assert new_digest != old_digest

    # Simulate an authorized administrator updating
    # the trusted signer and agent policy.
    (home / "signer.pub").write_bytes(
        public.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    )

    policy["agents"]["agent1"][
        "model_digest"
    ] = new_digest

    policy_path.write_text(json.dumps(policy))

    secret = bytes.fromhex(
        (home / "identity.key").read_text().strip()
    )

    new_token = Identity(secret).issue(
        "agent1",
        "demo-model",
        new_digest,
    )

    with TestClient(create_app(home)) as new_client:

        # The old identity must no longer authorize.
        old_identity = propose_in_session(
            new_client,
            old_token,
            old_session,
        ).json()

        assert old_identity["allowed"] is False
        assert old_identity["reason"] == (
            "model binding mismatch"
        )

        # Even a valid new identity cannot reuse
        # a session belonging to the previous model.
        old_binding = propose_in_session(
            new_client,
            new_token,
            old_session,
        ).json()

        assert old_binding["allowed"] is False
        assert old_binding["reason"] == (
            "workflow session not found"
        )

        # The replacement model can create a new session.
        created = create_workflow_session(
            new_client, new_token
        )

        assert created.status_code == 200

        new_session = created.json()["session_id"]

        assert new_session != old_session

        approved = propose_in_session(
            new_client,
            new_token,
            new_session,
        ).json()

        assert approved["allowed"] is True

        listing = new_client.get(
            "/v1/workflows/inspect/sessions",
            headers=auth_headers(new_token),
        )

        assert listing.status_code == 200

        ids = {
            item["session_id"]
            for item in listing.json()["sessions"]
        }

        assert old_session not in ids
        assert new_session in ids


def seed_matching_default_session(home):

    policy = json.loads(
        (home / "policy.json").read_text()
    )

    config = json.loads(
        (home / "workflows.json").read_text()
    )

    model_digest = policy["agents"]["agent1"][
        "model_digest"
    ]

    baseline_digest = WorkflowBaseline(config).digest

    store = WorkflowHistoryStore(
        home / "workflow_history.sqlite"
    )

    try:

        with store.transaction():

            return store.get_or_create_default_session(
                "agent1",
                "inspect",
                model_digest,
                baseline_digest,
            )

    finally:

        store.db.close()


def test_phase11c_strict_rejects_default_session(api):

    client, token, home = api

    enable_strict_workflows(home)

    # Construct a default session with matching digests
    # to isolate the explicit-session security check.
    default_id = seed_matching_default_session(home)

    with TestClient(create_app(home)) as strict_client:

        denied = propose_in_session(
            strict_client,
            token,
            default_id,
        ).json()

        assert denied["allowed"] is False

        assert denied["reason"] == (
            "workflow session not found"
        )

        created = create_workflow_session(
            strict_client, token
        )

        assert created.status_code == 200

        explicit_id = created.json()["session_id"]

        approved = propose_in_session(
            strict_client,
            token,
            explicit_id,
        ).json()

        assert approved["allowed"] is True


def test_phase11c_strict_listing_excludes_default(api):

    client, token, home = api

    enable_strict_workflows(home)

    default_id = seed_matching_default_session(home)

    with TestClient(create_app(home)) as strict_client:

        created = create_workflow_session(
            strict_client, token
        )

        assert created.status_code == 200

        explicit_id = created.json()["session_id"]

        response = strict_client.get(
            "/v1/workflows/inspect/sessions",
            headers=auth_headers(token),
        )

        assert response.status_code == 200

        ids = {
            item["session_id"]
            for item in response.json()["sessions"]
        }

        assert default_id not in ids
        assert explicit_id in ids


def test_phase11c_bound_session_survives_restart(api):

    client, token, home = api

    created = create_workflow_session(client, token)

    assert created.status_code == 200

    session_id = created.json()["session_id"]

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        original = db.execute("""
            SELECT model_digest, baseline_digest
            FROM workflow_sessions
            WHERE session_id = ?
        """, (session_id,)).fetchone()

    assert original is not None
    assert all(original)

    with TestClient(create_app(home)) as new_client:

        approved = propose_in_session(
            new_client,
            token,
            session_id,
        ).json()

        assert approved["allowed"] is True
        assert approved["session_id"] == session_id

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        persisted = db.execute("""
            SELECT model_digest, baseline_digest
            FROM workflow_sessions
            WHERE session_id = ?
        """, (session_id,)).fetchone()

    assert persisted == original

    with TestClient(create_app(home)) as final_client:

        repeated = propose_in_session(
            final_client,
            token,
            session_id,
        ).json()

        assert repeated["allowed"] is False

        assert repeated["supervisor"]["evidence"] == [
            "workflow_complete"
        ]



# =====================================================
# PHASE 12D.1 EXECUTION CONFIGURATION
# =====================================================


def test_phase12d1_execution_disabled(api):

    client, token, home = api

    (home / "execution.json").write_text(
        json.dumps({"enabled": False})
    )

    app = create_app(home)

    with TestClient(app) as new_client:

        response = new_client.get("/health")

        assert response.status_code == 200


def test_phase12d1_invalid_config_rejects_startup(api):

    client, token, home = api

    (home / "execution.json").write_text(
        json.dumps({"enabled": "true"})
    )

    with pytest.raises(
        ValueError,
        match="execution enabled must be a boolean",
    ):
        create_app(home)


def test_phase12d1_legacy_mode_rejects_execution(api):

    client, token, home = api

    (home / "execution.json").write_text(
        json.dumps({"enabled": True})
    )

    with pytest.raises(
        ValueError,
        match="execution requires mandatory",
    ):
        create_app(home)


def test_phase12d1_strict_execution_configuration(api):

    client, token, home = api

    enable_strict_workflows(home)

    workspace = home / "workspace"
    workspace.mkdir()

    (workspace / "public.txt").write_text(
        "Approved execution content"
    )

    (home / "execution.json").write_text(
        json.dumps({"enabled": True})
    )

    app = create_app(home)

    with TestClient(app) as new_client:

        response = new_client.get("/health")

        assert response.status_code == 200


def test_phase12d2_disabled_endpoint_rejects_execution(api):

    client, token, home = api

    response = client.post(
        "/v1/execute",
        headers=auth_headers(token),
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "execution not enabled"


# =====================================================
# PHASE 12D.2 AUTHORIZED EXECUTION
# =====================================================


@pytest.fixture
def execution_api(api):

    client, token, home = api

    enable_strict_workflows(home)

    workspace = home / "workspace"
    workspace.mkdir(mode=0o700)

    public = workspace / "public.txt"

    public.write_text(
        "Approved execution content"
    )

    public.chmod(0o600)

    (home / "execution.json").write_text(
        json.dumps({"enabled": True})
    )

    with TestClient(create_app(home)) as execution_client:

        yield execution_client, token, home


def execution_session(client, token):

    response = create_workflow_session(
        client, token
    )

    assert response.status_code == 200

    return response.json()["session_id"]


def execute_action(
    client,
    token,
    session_id,
    action="file.read",
    resource="public.txt",
    workflow="inspect",
    arguments=None,
    payload="",
):

    return client.post(
        "/v1/execute",
        headers=auth_headers(token),
        json={
            "action": action,
            "resource": resource,
            "workflow": workflow,
            "session_id": session_id,
            "arguments": arguments or {},
            "payload": payload,
        },
    )


def execution_history_count(home, session_id):

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        return db.execute(
            "SELECT COUNT(*) "
            "FROM workflow_execution_steps "
            "WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]


def test_phase12d2_authorized_execution(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200

    data = response.json()

    assert data["allowed"] is True
    assert data["executed"] is True

    assert data["output"] == (
        "Approved execution content"
    )

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12d2_missing_bearer(execution_api):

    client, token, home = execution_api

    response = client.post(
        "/v1/execute",
        json={
            "action": "file.read",
            "resource": "public.txt",
        },
    )

    assert response.status_code == 401


def test_phase12d2_invalid_bearer(execution_api):

    client, token, home = execution_api

    response = execute_action(
        client,
        "invalid-token",
        "invalid-session",
    )

    assert response.status_code == 401


def test_phase12d2_policy_denial(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    (home / "workspace" / "secret.txt").write_text(
        "Confidential test content"
    )

    data = execute_action(
        client,
        token,
        session_id,
        resource="secret.txt",
    ).json()

    assert data["allowed"] is False
    assert data["executed"] is False
    assert data["output"] is None
    assert data["reason"] == "policy denied"

    assert execution_history_count(
        home, session_id
    ) == 0


def test_phase12d2_missing_workflow(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    data = execute_action(
        client,
        token,
        session_id,
        workflow=None,
    ).json()

    assert data["executed"] is False
    assert data["reason"] == "workflow required"
    assert data["output"] is None


def test_phase12d2_missing_session(execution_api):

    client, token, home = execution_api

    data = execute_action(
        client, token, None
    ).json()

    assert data["executed"] is False

    assert data["reason"] == (
        "workflow session required"
    )


def test_phase12d2_invalid_session(execution_api):

    client, token, home = execution_api

    data = execute_action(
        client,
        token,
        "invalid-session",
    ).json()

    assert data["executed"] is False
    assert data["output"] is None

    assert data["reason"] == (
        "workflow session not found"
    )


def test_phase12d2_unknown_workflow(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    data = execute_action(
        client,
        token,
        session_id,
        workflow="unknown",
    ).json()

    assert data["executed"] is False
    assert data["reason"] == "unknown workflow"


def test_phase12d2_tampered_model(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    (home / "models" / "demo.gguf").write_bytes(
        b"tampered model"
    )

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["executed"] is False
    assert data["output"] is None
    assert "digest mismatch" in data["reason"]

    assert execution_history_count(
        home, session_id
    ) == 0


def test_phase12d2_quarantined_agent(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    for _ in range(3):

        execute_action(
            client,
            token,
            session_id,
            action="shell.exec",
            resource="/bin/bash",
        )

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["executed"] is False
    assert data["quarantined"] is True
    assert data["reason"] == "quarantined"
    assert data["output"] is None


def test_phase12d2_repeated_execution(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    first = execute_action(
        client, token, session_id
    ).json()

    assert first["executed"] is True

    second = execute_action(
        client, token, session_id
    ).json()

    assert second["executed"] is False
    assert second["output"] is None

    assert second["supervisor"]["evidence"] == [
        "workflow_complete"
    ]

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12d2_failed_read_preserves_history(
    execution_api,
):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    public = home / "workspace" / "public.txt"

    public.unlink()

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["allowed"] is True
    assert data["executed"] is False
    assert data["output"] is None
    assert data["reason"] == "resource not found"

    assert execution_history_count(
        home, session_id
    ) == 0

    public.write_text("Restored content")

    retry = execute_action(
        client, token, session_id
    ).json()

    assert retry["executed"] is True
    assert retry["output"] == "Restored content"


def test_phase12d2_proposal_does_not_advance_history(
    execution_api,
):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    proposal = propose_in_session(
        client, token, session_id
    ).json()

    assert proposal["allowed"] is True
    assert "output" not in proposal

    assert execution_history_count(
        home, session_id
    ) == 0

    result = execute_action(
        client, token, session_id
    ).json()

    assert result["executed"] is True

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12d2_forbidden_arguments(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    data = execute_action(
        client,
        token,
        session_id,
        arguments={"command": "test"},
    ).json()

    assert data["executed"] is False
    assert data["output"] is None

    assert execution_history_count(
        home, session_id
    ) == 0


def test_phase12d2_unsupported_payload(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    data = execute_action(
        client,
        token,
        session_id,
        payload="unexpected payload",
    ).json()

    assert data["executed"] is False
    assert data["reason"] == "unsupported payload"

    assert execution_history_count(
        home, session_id
    ) == 0


def test_phase12d2_stale_session_binding(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        db.execute(
            "UPDATE workflow_sessions "
            "SET baseline_digest = ? "
            "WHERE session_id = ?",
            ("0" * 64, session_id),
        )

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["executed"] is False

    assert data["reason"] == (
        "workflow session not found"
    )


def test_phase12d2_execution_audit(execution_api):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["executed"] is True

    audit_path = home / "audit.jsonl"

    assert Audit(audit_path).verify() is True

    content = audit_path.read_text()

    records = [
        json.loads(line)
        for line in content.splitlines()
    ]

    event = records[-1]["event"]

    assert event["event"] == "execution_result"
    assert event["executed"] is True
    assert event["session_id"] == session_id

    assert token not in content
    assert "Approved execution content" not in content


def test_phase12d2_restart_preserves_execution_history(
    execution_api,
):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    assert execute_action(
        client, token, session_id
    ).json()["executed"] is True

    with TestClient(create_app(home)) as restarted:

        data = execute_action(
            restarted, token, session_id
        ).json()

    assert data["executed"] is False

    assert data["supervisor"]["evidence"] == [
        "workflow_complete"
    ]



# =====================================================
# PHASE 12E.1 SEPARATE EXECUTION HISTORY
# =====================================================


def test_phase12e1_execution_table_created(api):

    client, token, home = api

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        tables = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table'"
            )
        }

    assert "workflow_session_steps" in tables
    assert "workflow_execution_steps" in tables


def test_phase12e1_proposal_history_isolated(api):

    client, token, home = api

    session_id = execution_session(client, token)

    result = propose_in_session(
        client, token, session_id
    ).json()

    assert result["allowed"] is True

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        count = db.execute(
            "SELECT COUNT(*) "
            "FROM workflow_session_steps "
            "WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]

    assert count == 1

    assert execution_history_count(
        home, session_id
    ) == 0


def test_phase12e1_execution_history_isolated(
    execution_api,
):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    result = execute_action(
        client, token, session_id
    ).json()

    assert result["executed"] is True

    assert execution_history_count(
        home, session_id
    ) == 1

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        count = db.execute(
            "SELECT COUNT(*) "
            "FROM workflow_session_steps "
            "WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]

    assert count == 0


def test_phase12e1_old_proposal_cannot_complete_execution(
    execution_api,
):

    client, token, home = execution_api

    session_id = execution_session(client, token)

    with managed_test_connection(
        home / "workflow_history.sqlite"
    ) as db:

        db.execute(
            "INSERT INTO workflow_session_steps "
            "(session_id, step_index, action, resource) "
            "VALUES (?, ?, ?, ?)",
            (
                session_id,
                0,
                "file.read",
                "public.txt",
            ),
        )

    assert execution_history_count(
        home, session_id
    ) == 0

    result = execute_action(
        client, token, session_id
    ).json()

    assert result["executed"] is True

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12e1_separate_execution_sessions(
    execution_api,
):

    client, token, home = execution_api

    first = execution_session(client, token)
    second = execution_session(client, token)

    assert first != second

    result = execute_action(
        client, token, first
    ).json()

    assert result["executed"] is True

    assert execution_history_count(
        home, first
    ) == 1

    assert execution_history_count(
        home, second
    ) == 0

    result = execute_action(
        client, token, second
    ).json()

    assert result["executed"] is True

    assert execution_history_count(
        home, second
    ) == 1


def test_phase12e1_migration_preserves_proposals(
    tmp_path,
):

    path = tmp_path / "workflow_history.sqlite"

    create_legacy_session_database(path)

    store = WorkflowHistoryStore(path)

    try:

        assert store.get_history(
            "legacy-session"
        ) == [
            ("file.read", "public.txt")
        ]

        assert store.get_execution_history(
            "legacy-session"
        ) == []

    finally:

        store.db.close()


def test_phase12e1_repeated_migration(tmp_path):

    path = tmp_path / "workflow_history.sqlite"

    create_legacy_session_database(path)

    for _ in range(3):

        store = WorkflowHistoryStore(path)

        try:

            assert len(
                store.get_history("legacy-session")
            ) == 1

            assert store.get_execution_history(
                "legacy-session"
            ) == []

            assert store.db.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0] == "ok"

            assert store.db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall() == []

        finally:

            store.db.close()


def test_phase12e1_execution_mode_switch(api):

    client, token, home = api

    enable_strict_workflows(home)

    workspace = home / "workspace"
    workspace.mkdir(mode=0o700)

    public = workspace / "public.txt"
    public.write_text("Approved content")
    public.chmod(0o600)

    config = home / "execution.json"

    config.write_text(
        json.dumps({"enabled": False})
    )

    with TestClient(create_app(home)) as disabled:

        session_id = execution_session(
            disabled, token
        )

        result = propose_in_session(
            disabled, token, session_id
        ).json()

        assert result["allowed"] is True

    assert execution_history_count(
        home, session_id
    ) == 0

    config.write_text(
        json.dumps({"enabled": True})
    )

    with TestClient(create_app(home)) as enabled:

        result = execute_action(
            enabled, token, session_id
        ).json()

        assert result["executed"] is True
        assert result["output"] == "Approved content"

    assert execution_history_count(
        home, session_id
    ) == 1


# =====================================================
# PHASE 12E.2 API OUTCOME CLASSIFICATION
# =====================================================


def read_agent_security(home):

    with managed_test_connection(
        home / "security_state.sqlite"
    ) as db:

        row = db.execute(
            "SELECT violation_count, quarantined "
            "FROM agent_security "
            "WHERE agent_id = ?",
            ("agent1",),
        ).fetchone()

    if row is None:
        return 0, False

    return row[0], bool(row[1])


def test_phase12e2_success_outcome(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["allowed"] is True
    assert data["executed"] is True
    assert data["outcome"] == "success"
    assert read_agent_security(home) == (0, False)


def test_phase12e2_policy_denial_outcome(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    data = execute_action(
        client, token, session_id,
        action="shell.exec",
    ).json()

    assert data["allowed"] is False
    assert data["executed"] is False
    assert data["outcome"] == "security_violation"
    assert read_agent_security(home) == (1, False)


def test_phase12e2_missing_file_is_operational(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    (home / "workspace" / "public.txt").unlink()

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["allowed"] is True
    assert data["executed"] is False
    assert data["outcome"] == "operational_failure"
    assert data["output"] is None
    assert read_agent_security(home) == (0, False)
    assert execution_history_count(home, session_id) == 0


def test_phase12e2_repeated_operational_failures(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    (home / "workspace" / "public.txt").unlink()

    for _ in range(10):

        data = execute_action(
            client, token, session_id
        ).json()

        assert data["outcome"] == "operational_failure"
        assert data["quarantined"] is False

    assert read_agent_security(home) == (0, False)
    assert execution_history_count(home, session_id) == 0


def test_phase12e2_operational_failure_preserves_count(
    execution_api,
):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    execute_action(
        client, token, session_id,
        action="shell.exec",
    )

    assert read_agent_security(home) == (1, False)

    (home / "workspace" / "public.txt").unlink()

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["outcome"] == "operational_failure"
    assert read_agent_security(home) == (1, False)


def test_phase12e2_security_violations_quarantine(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    for _ in range(3):

        data = execute_action(
            client, token, session_id,
            action="shell.exec",
        ).json()

        assert data["outcome"] == "security_violation"

    assert data["quarantined"] is True
    assert read_agent_security(home) == (3, True)


def test_phase12e2_success_resets_violation_count(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    for _ in range(2):

        execute_action(
            client, token, session_id,
            action="shell.exec",
        )

    assert read_agent_security(home) == (2, False)

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["outcome"] == "success"
    assert read_agent_security(home) == (0, False)


def test_phase12e2_preview_cannot_reset_violations(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    execute_action(
        client, token, session_id,
        action="shell.exec",
    )

    for _ in range(5):

        preview = propose_in_session(
            client, token, session_id
        ).json()

        assert preview["allowed"] is True

    assert read_agent_security(home) == (1, False)
    assert execution_history_count(home, session_id) == 0


def test_phase12e2_preview_cannot_bypass_quarantine(
    execution_api,
):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    for index in range(3):

        data = execute_action(
            client, token, session_id,
            action="shell.exec",
        ).json()

        if index < 2:

            preview = propose_in_session(
                client, token, session_id
            ).json()

            assert preview["allowed"] is True

    assert data["quarantined"] is True

    preview = propose_in_session(
        client, token, session_id
    ).json()

    assert preview["allowed"] is False
    assert read_agent_security(home) == (3, True)


def test_phase12e2_retry_after_operational_failure(
    execution_api,
):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    public = home / "workspace" / "public.txt"
    public.unlink()

    for _ in range(5):

        data = execute_action(
            client, token, session_id
        ).json()

        assert data["outcome"] == "operational_failure"

    public.write_text("Restored content")
    public.chmod(0o600)

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["outcome"] == "success"
    assert data["output"] == "Restored content"
    assert execution_history_count(home, session_id) == 1


@pytest.mark.parametrize(
    "executed,outcome",
    [
        (True, "operational_failure"),
        (False, "success"),
        (True, "security_violation"),
        (False, "unknown_outcome"),
    ],
)
def test_phase12e2_invalid_broker_outcome(
    execution_api,
    monkeypatch,
    executed,
    outcome,
):

    from secureclaw.execution import (
        ExecutionBroker,
        ExecutionResult,
    )

    client, token, home = execution_api
    session_id = execution_session(client, token)

    def invalid_result(self, request):

        return ExecutionResult(
            executed=executed,
            action=request.action,
            resource=request.resource,
            reason="inconsistent broker result",
            output="Must not be disclosed",
            outcome=outcome,
        )

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        invalid_result,
    )

    data = execute_action(
        client, token, session_id
    ).json()

    assert data["executed"] is False
    assert data["output"] is None
    assert data["outcome"] == "security_violation"
    assert data["reason"] == "invalid broker outcome"
    assert execution_history_count(home, session_id) == 0
    assert read_agent_security(home) == (1, False)


def test_phase12e2_outcome_survives_restart(execution_api):

    client, token, home = execution_api
    session_id = execution_session(client, token)

    execute_action(
        client, token, session_id,
        action="shell.exec",
    )

    (home / "workspace" / "public.txt").unlink()

    with TestClient(create_app(home)) as restarted:

        for _ in range(5):

            data = execute_action(
                restarted, token, session_id
            ).json()

            assert data["outcome"] == "operational_failure"
            assert data["quarantined"] is False

    assert read_agent_security(home) == (1, False)



# =====================================================
# PHASE 12E.2 - EXECUTION OUTCOME AUDIT REGRESSION
# =====================================================


def read_execution_audit_events(home):
    audit_path = home / "audit.jsonl"

    assert audit_path.exists()
    assert Audit(audit_path).verify() is True

    records = [
        json.loads(line)
        for line in audit_path.read_text().splitlines()
        if line.strip()
    ]

    return [
        record["event"]
        for record in records
        if record["event"].get("event")
        == "execution_result"
    ]


def assert_execution_audit_matches(
    event, response, session_id
):
    assert event["event"] == "execution_result"
    assert event["agent_id"] == "agent1"
    assert event["session_id"] == session_id

    for field in (
        "allowed",
        "executed",
        "outcome",
        "reason",
        "quarantined",
        "supervisor",
    ):
        assert event[field] == response[field]

    assert "output" not in event
    assert "token" not in event
    assert "authorization" not in event


def test_phase12e2_audit_success_outcome(execution_api):
    client, token, home = execution_api
    session_id = execution_session(client, token)

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    data = response.json()

    assert data["outcome"] == "success"
    assert data["allowed"] is True
    assert data["executed"] is True

    events = read_execution_audit_events(home)

    assert len(events) == 1

    assert_execution_audit_matches(
        events[-1], data, session_id
    )

    content = (home / "audit.jsonl").read_text()

    assert token not in content
    assert "Approved execution content" not in content


def test_phase12e2_audit_operational_failure(
    execution_api,
):
    client, token, home = execution_api
    session_id = execution_session(client, token)

    (home / "workspace" / "public.txt").unlink()

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    data = response.json()

    assert data["outcome"] == "operational_failure"
    assert data["allowed"] is True
    assert data["executed"] is False
    assert data["output"] is None

    events = read_execution_audit_events(home)

    assert len(events) == 1

    assert_execution_audit_matches(
        events[-1], data, session_id
    )

    assert token not in (
        home / "audit.jsonl"
    ).read_text()


def test_phase12e2_audit_security_violation(
    execution_api,
):
    client, token, home = execution_api
    session_id = execution_session(client, token)

    response = execute_action(
        client,
        token,
        session_id,
        action="shell.exec",
    )

    assert response.status_code == 200
    data = response.json()

    assert data["outcome"] == "security_violation"
    assert data["allowed"] is False
    assert data["executed"] is False

    events = read_execution_audit_events(home)

    assert len(events) == 1

    assert_execution_audit_matches(
        events[-1], data, session_id
    )

    assert events[-1]["action"] == "shell.exec"


def test_phase12e2_audit_mixed_outcome_order(
    execution_api,
):
    client, token, home = execution_api
    session_id = execution_session(client, token)

    first = execute_action(
        client,
        token,
        session_id,
        action="shell.exec",
    ).json()

    workspace_file = home / "workspace" / "public.txt"
    workspace_file.unlink()

    second = execute_action(
        client, token, session_id
    ).json()

    workspace_file.write_text(
        "Restored audit test content"
    )
    workspace_file.chmod(0o600)

    third = execute_action(
        client, token, session_id
    ).json()

    events = read_execution_audit_events(home)

    assert len(events) == 3

    assert [
        event["outcome"] for event in events
    ] == [
        "security_violation",
        "operational_failure",
        "success",
    ]

    for event, data in zip(
        events, (first, second, third)
    ):
        assert_execution_audit_matches(
            event, data, session_id
        )

    assert read_agent_security(home) == (0, False)

    content = (home / "audit.jsonl").read_text()

    assert token not in content
    assert "Restored audit test content" not in content


def test_phase12e2_audit_quarantine_transition(
    execution_api,
):
    client, token, home = execution_api
    session_id = execution_session(client, token)

    responses = []

    for _ in range(3):
        response = execute_action(
            client,
            token,
            session_id,
            action="shell.exec",
        )

        assert response.status_code == 200
        responses.append(response.json())

    events = read_execution_audit_events(home)

    assert len(events) == 3

    assert [
        event["quarantined"] for event in events
    ] == [False, False, True]

    assert all(
        event["outcome"] == "security_violation"
        for event in events
    )

    for event, data in zip(events, responses):
        assert_execution_audit_matches(
            event, data, session_id
        )

    assert read_agent_security(home) == (3, True)


def test_phase12e2_audit_invalid_broker_outcome(
    execution_api,
    monkeypatch,
):
    from secureclaw.execution import (
        ExecutionBroker,
        ExecutionResult,
    )

    client, token, home = execution_api
    session_id = execution_session(client, token)

    def invalid_result(self, request):
        return ExecutionResult(
            executed=True,
            action=request.action,
            resource=request.resource,
            reason="inconsistent broker result",
            output="PRIVATE_BROKER_OUTPUT",
            outcome="operational_failure",
        )

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        invalid_result,
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    data = response.json()

    assert data["executed"] is False
    assert data["output"] is None
    assert data["outcome"] == "security_violation"
    assert data["reason"] == "invalid broker outcome"

    events = read_execution_audit_events(home)

    assert len(events) == 1

    assert_execution_audit_matches(
        events[-1], data, session_id
    )

    content = (home / "audit.jsonl").read_text()

    assert "PRIVATE_BROKER_OUTPUT" not in content
    assert token not in content

    assert execution_history_count(
        home, session_id
    ) == 0


# -------------------------------------------------
# PHASE 12E.3C - PRE-EXECUTION AUDIT INTEGRITY
# -------------------------------------------------


def test_phase12e3c_valid_audit(execution_api):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    from secureclaw.core import Audit

    assert Audit(home / "audit.jsonl").verify()

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200

    data = response.json()

    assert data["allowed"] is True
    assert data["executed"] is True
    assert data["outcome"] == "success"

    assert execution_history_count(
        home, session_id
    ) == 1

    assert Audit(home / "audit.jsonl").verify()


def assert_phase12e3c_audit_rejection(
    client,
    token,
    home,
    session_id,
):
    audit_path = home / "audit.jsonl"

    before_audit = audit_path.read_bytes()
    before_security = read_agent_security(home)

    before_history = execution_history_count(
        home, session_id
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "audit integrity unavailable"
    }

    assert audit_path.read_bytes() == before_audit

    assert read_agent_security(
        home
    ) == before_security

    assert execution_history_count(
        home, session_id
    ) == before_history

    assert "Approved execution content" not in (
        response.text
    )


def test_phase12e3c_tampered_audit(execution_api):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    audit_path = home / "audit.jsonl"

    records = [
        json.loads(line)
        for line in audit_path.read_text().splitlines()
    ]

    records[0]["event"]["event"] = "tampered"

    audit_path.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        )
    )

    assert_phase12e3c_audit_rejection(
        client, token, home, session_id
    )


def test_phase12e3c_malformed_audit(execution_api):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    audit_path = home / "audit.jsonl"

    with audit_path.open("ab") as file:
        file.write(b"invalid-json\n")

    assert_phase12e3c_audit_rejection(
        client, token, home, session_id
    )


def test_phase12e3c_incomplete_audit(execution_api):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    audit_path = home / "audit.jsonl"

    content = audit_path.read_bytes()

    assert content.endswith(b"\n")

    audit_path.write_bytes(content[:-1])

    assert_phase12e3c_audit_rejection(
        client, token, home, session_id
    )


def test_phase12e3c_broker_not_invoked(
    execution_api,
    monkeypatch,
):
    from secureclaw.core import Audit
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    calls = []

    def unexpected_execution(self, request):
        calls.append(request)

        raise AssertionError(
            "Broker must not execute when audit fails"
        )

    monkeypatch.setattr(
        Audit,
        "verify",
        lambda self: False
    )

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        unexpected_execution
    )

    assert_phase12e3c_audit_rejection(
        client, token, home, session_id
    )

    assert calls == []


def test_phase12e3c_retry_after_audit_restoration(
    execution_api,
):
    from secureclaw.core import Audit

    client, token, home = execution_api

    session_id = execution_session(client, token)

    audit_path = home / "audit.jsonl"

    original = audit_path.read_bytes()

    audit_path.write_bytes(
        original + b"invalid-record\n"
    )

    assert_phase12e3c_audit_rejection(
        client, token, home, session_id
    )

    assert execution_history_count(
        home, session_id
    ) == 0

    # Restore only the isolated test fixture.
    audit_path.write_bytes(original)

    assert Audit(audit_path).verify()

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    assert response.json()["executed"] is True
    assert response.json()["outcome"] == "success"

    assert execution_history_count(
        home, session_id
    ) == 1

    assert Audit(audit_path).verify()


# -------------------------------------------------
# PHASE 12E.3D - DURABLE EXECUTION INTENT
# -------------------------------------------------


def read_phase12e3d_events(home, event_type):

    audit_path = home / "audit.jsonl"

    assert Audit(audit_path).verify() is True

    records = [
        json.loads(line)
        for line in audit_path.read_text().splitlines()
    ]

    return [
        record["event"]
        for record in records
        if record["event"].get("event") == event_type
    ]


def test_phase12e3d_intent_before_broker(
    execution_api,
    monkeypatch,
):
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    original_execute = ExecutionBroker.execute

    calls = []

    def checked_execute(self, request):

        intents = read_phase12e3d_events(
            home, "execution_intent"
        )

        assert len(intents) == 1

        intent = intents[0]

        assert intent["session_id"] == session_id
        assert intent["action"] == request.action
        assert intent["resource"] == request.resource
        assert intent["execution_id"]

        assert read_phase12e3d_events(
            home, "execution_result"
        ) == []

        calls.append(intent["execution_id"])

        return original_execute(self, request)

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        checked_execute,
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    assert response.json()["executed"] is True
    assert len(calls) == 1


def test_phase12e3d_intent_result_correlation(
    execution_api,
):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    assert response.json()["executed"] is True

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == 1
    assert len(results) == 1

    assert intents[0]["execution_id"]
    assert (
        intents[0]["execution_id"]
        == results[0]["execution_id"]
    )

    for field in (
        "agent_id",
        "model_id",
        "model_digest",
        "action",
        "resource",
        "workflow",
        "session_id",
    ):
        assert intents[0][field] == results[0][field]


def test_phase12e3d_intent_failure_blocks_broker(
    execution_api,
    monkeypatch,
):
    from secureclaw.core import AuditError
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    original_append = Audit.append

    calls = []

    def failing_append(self, event):

        if event.get("event") == "execution_intent":
            raise AuditError(
                "simulated intent write failure"
            )

        return original_append(self, event)

    def unexpected_execute(self, request):

        calls.append(request)

        raise AssertionError(
            "Broker executed without durable intent"
        )

    monkeypatch.setattr(
        Audit, "append", failing_append
    )

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        unexpected_execute,
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "execution intent unavailable"
    }

    assert calls == []


def test_phase12e3d_intent_failure_preserves_state(
    execution_api,
    monkeypatch,
):
    from secureclaw.core import AuditError

    client, token, home = execution_api

    session_id = execution_session(client, token)

    audit_path = home / "audit.jsonl"

    before_audit = audit_path.read_bytes()
    before_security = read_agent_security(home)

    original_append = Audit.append

    def failing_append(self, event):

        if event.get("event") == "execution_intent":
            raise AuditError(
                "simulated intent write failure"
            )

        return original_append(self, event)

    monkeypatch.setattr(
        Audit, "append", failing_append
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 503

    assert execution_history_count(
        home, session_id
    ) == 0

    assert read_agent_security(
        home
    ) == before_security

    assert audit_path.read_bytes() == before_audit
    assert Audit(audit_path).verify() is True

    assert "Approved execution content" not in (
        response.text
    )


def test_phase12e3d_denial_has_no_intent(
    execution_api,
):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    response = execute_action(
        client,
        token,
        session_id,
        action="shell.exec",
    )

    assert response.status_code == 200
    assert response.json()["allowed"] is False
    assert response.json()["executed"] is False

    assert read_phase12e3d_events(
        home, "execution_intent"
    ) == []

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(results) == 1
    assert results[0]["execution_id"] is None


def test_phase12e3d_unique_execution_ids(
    execution_api,
):
    client, token, home = execution_api

    first = execution_session(client, token)
    second = execution_session(client, token)

    for session_id in (first, second):

        response = execute_action(
            client, token, session_id
        )

        assert response.status_code == 200
        assert response.json()["executed"] is True

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == 2
    assert len(results) == 2

    intent_ids = {
        event["execution_id"]
        for event in intents
    }

    result_ids = {
        event["execution_id"]
        for event in results
    }

    assert len(intent_ids) == 2
    assert intent_ids == result_ids
    assert None not in intent_ids


def test_phase12e3d_intent_privacy(
    execution_api,
):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200
    assert response.json()["executed"] is True

    raw = (home / "audit.jsonl").read_text()

    assert token not in raw
    assert "Approved execution content" not in raw

    for event_type in (
        "execution_intent",
        "execution_result",
    ):
        events = read_phase12e3d_events(
            home, event_type
        )

        assert len(events) == 1

        for event in events:

            assert "token" not in event
            assert "authorization" not in event
            assert "output" not in event
            assert "payload" not in event
            assert "arguments" not in event


def test_phase12e3d_operational_failure_correlation(
    execution_api,
):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    (home / "workspace" / "public.txt").unlink()

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200

    data = response.json()

    assert data["allowed"] is True
    assert data["executed"] is False
    assert data["outcome"] == "operational_failure"
    assert data["output"] is None

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == 1
    assert len(results) == 1

    assert intents[0]["execution_id"]

    assert (
        intents[0]["execution_id"]
        == results[0]["execution_id"]
    )

    assert results[0]["outcome"] == (
        "operational_failure"
    )

    assert execution_history_count(
        home, session_id
    ) == 0



# =====================================================
# PHASE 12E.3E — EXECUTION RESULT AUDIT FAILURE
# =====================================================


@pytest.mark.parametrize(
    "scenario,expected_calls,expected_history,expected_intents",
    [
        ("success", 1, 1, 1),
        ("operational_failure", 1, 0, 1),
        ("denial", 0, 0, 0),
    ],
)
def test_phase12e3e_result_audit_failure(
    execution_api,
    monkeypatch,
    scenario,
    expected_calls,
    expected_history,
    expected_intents,
):
    from secureclaw.core import AuditError
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    original_append = Audit.append
    original_execute = ExecutionBroker.execute

    calls = []
    attempted_results = []

    private_error = "internal-audit-error-sensitive"

    def failing_append(self, event):

        if event.get("event") == "execution_result":

            attempted_results.append(dict(event))

            raise AuditError(private_error)

        return original_append(self, event)

    def tracked_execute(self, request):

        calls.append(request)

        return original_execute(self, request)

    monkeypatch.setattr(
        Audit, "append", failing_append
    )

    monkeypatch.setattr(
        ExecutionBroker, "execute", tracked_execute
    )

    action = "file.read"

    if scenario == "operational_failure":

        (home / "workspace" / "public.txt").unlink()

    elif scenario == "denial":

        action = "shell.exec"

    response = execute_action(
        client,
        token,
        session_id,
        action=action,
    )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "execution result unavailable"
    }

    assert private_error not in response.text

    assert "Approved execution content" not in response.text

    assert token not in response.text

    assert len(calls) == expected_calls

    assert len(attempted_results) == 1

    assert execution_history_count(
        home, session_id
    ) == expected_history

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == expected_intents

    assert results == []

    if expected_intents:

        assert intents[0]["execution_id"]

        assert (
            intents[0]["execution_id"]
            == attempted_results[0]["execution_id"]
        )

    else:

        assert attempted_results[0]["execution_id"] is None

    assert "output" not in attempted_results[0]

    raw = (home / "audit.jsonl").read_text()

    assert private_error not in raw
    assert token not in raw
    assert "Approved execution content" not in raw


def test_phase12e3e_ambiguous_result_completion(
    execution_api,
    monkeypatch,
):
    from secureclaw.core import AuditError
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    original_append = Audit.append
    original_execute = ExecutionBroker.execute

    calls = []

    def ambiguous_append(self, event):

        result = original_append(self, event)

        if event.get("event") == "execution_result":

            raise AuditError(
                "simulated ambiguous audit completion"
            )

        return result

    def tracked_execute(self, request):

        calls.append(request)

        return original_execute(self, request)

    monkeypatch.setattr(
        Audit, "append", ambiguous_append
    )

    monkeypatch.setattr(
        ExecutionBroker, "execute", tracked_execute
    )

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "execution result unavailable"
    }

    assert "Approved execution content" not in response.text

    assert len(calls) == 1

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == 1
    assert len(results) == 1

    assert (
        intents[0]["execution_id"]
        == results[0]["execution_id"]
    )

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12e3e_successful_result_regression(
    execution_api,
):
    client, token, home = execution_api

    session_id = execution_session(client, token)

    response = execute_action(
        client, token, session_id
    )

    assert response.status_code == 200

    data = response.json()

    assert data["allowed"] is True
    assert data["executed"] is True
    assert data["outcome"] == "success"
    assert data["output"] == "Approved execution content"

    intents = read_phase12e3d_events(
        home, "execution_intent"
    )

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(intents) == 1
    assert len(results) == 1

    assert (
        intents[0]["execution_id"]
        == results[0]["execution_id"]
    )

    assert "output" not in results[0]

    assert execution_history_count(
        home, session_id
    ) == 1


def test_phase12e3e_denial_result_regression(
    execution_api,
    monkeypatch,
):
    from secureclaw.execution import ExecutionBroker

    client, token, home = execution_api

    session_id = execution_session(client, token)

    def unexpected_execute(self, request):

        raise AssertionError(
            "Denied request reached execution broker"
        )

    monkeypatch.setattr(
        ExecutionBroker,
        "execute",
        unexpected_execute,
    )

    response = execute_action(
        client,
        token,
        session_id,
        action="shell.exec",
    )

    assert response.status_code == 200

    data = response.json()

    assert data["allowed"] is False
    assert data["executed"] is False
    assert data["output"] is None

    assert read_phase12e3d_events(
        home, "execution_intent"
    ) == []

    results = read_phase12e3d_events(
        home, "execution_result"
    )

    assert len(results) == 1
    assert results[0]["execution_id"] is None

    assert execution_history_count(
        home, session_id
    ) == 0
