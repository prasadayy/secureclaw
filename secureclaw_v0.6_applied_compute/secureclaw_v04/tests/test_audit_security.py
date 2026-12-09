import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from secureclaw.core import Audit, AuditError


@pytest.fixture
def audit_path(tmp_path):
    return tmp_path / "audit.jsonl"


def test_missing_audit_file(audit_path):
    assert not audit_path.exists()
    assert Audit(audit_path).verify() is True


def test_empty_audit_file(audit_path):
    audit_path.touch()

    assert Audit(audit_path).verify() is True


def test_multiple_audit_records(audit_path):
    audit = Audit(audit_path)

    first = audit.append({"event": "first"})
    second = audit.append({"event": "second"})
    third = audit.append({"event": "third"})

    assert len({first, second, third}) == 3
    assert audit.verify() is True

    records = [
        json.loads(line)
        for line in audit_path.read_text().splitlines()
    ]

    assert len(records) == 3
    assert records[0]["prev"] == "0" * 64
    assert records[1]["prev"] == first
    assert records[2]["prev"] == second
    assert records[2]["hash"] == third


def tamper_audit(audit_path):
    audit = Audit(audit_path)

    audit.append({"event": "original"})

    record = json.loads(audit_path.read_text())
    record["event"]["event"] = "modified"

    audit_path.write_text(
        json.dumps(record) + "\n"
    )

    return audit


def test_modified_audit_event(audit_path):
    audit = tamper_audit(audit_path)

    assert audit.verify() is False


def test_append_after_tampering(audit_path):
    audit = tamper_audit(audit_path)

    before = audit_path.read_bytes()

    with pytest.raises(AuditError):
        audit.append({"event": "new"})

    assert audit_path.read_bytes() == before
    assert audit.verify() is False


def assert_invalid_chain(audit_path, content):
    audit_path.write_bytes(content)

    audit = Audit(audit_path)

    assert audit.verify() is False

    before = audit_path.read_bytes()

    with pytest.raises(AuditError):
        audit.append({"event": "new"})

    assert audit_path.read_bytes() == before


def test_malformed_audit_json(audit_path):
    assert_invalid_chain(
        audit_path,
        b"not-valid-json\n"
    )


def test_incomplete_audit_record(audit_path):
    audit = Audit(audit_path)
    audit.append({"event": "original"})

    content = audit_path.read_bytes()

    assert content.endswith(b"\n")

    assert_invalid_chain(
        audit_path,
        content[:-1]
    )


def test_duplicate_audit_fields(audit_path):
    assert_invalid_chain(
        audit_path,
        b'{"ts":1,"ts":2,"event":{}}\n'
    )


def test_invalid_audit_record_structure(audit_path):
    assert_invalid_chain(
        audit_path,
        b'["invalid","record"]\n'
    )


def test_invalid_audit_timestamp(audit_path):
    audit = Audit(audit_path)
    audit.append({"event": "original"})

    record = json.loads(audit_path.read_text())
    record["ts"] = True

    assert_invalid_chain(
        audit_path,
        (json.dumps(record) + "\n").encode()
    )


def test_invalid_audit_event_type(audit_path):
    audit = Audit(audit_path)
    audit.append({"event": "original"})

    record = json.loads(audit_path.read_text())
    record["event"] = "invalid"

    assert_invalid_chain(
        audit_path,
        (json.dumps(record) + "\n").encode()
    )


def test_invalid_audit_hash(audit_path):
    audit = Audit(audit_path)
    audit.append({"event": "original"})

    record = json.loads(audit_path.read_text())
    record["hash"] = "f" * 64

    assert_invalid_chain(
        audit_path,
        (json.dumps(record) + "\n").encode()
    )


def test_invalid_audit_append_input(audit_path):
    audit = Audit(audit_path)

    with pytest.raises(AuditError):
        audit.append("invalid")

    assert not audit_path.exists()


def test_concurrent_audit_writers(audit_path):
    total = 40

    def write_event(index):
        audit = Audit(audit_path)

        return audit.append({
            "event": "concurrent",
            "index": index
        })

    with ThreadPoolExecutor(max_workers=8) as pool:
        hashes = list(
            pool.map(write_event, range(total))
        )

    assert len(set(hashes)) == total
    assert Audit(audit_path).verify() is True

    records = [
        json.loads(line)
        for line in audit_path.read_text().splitlines()
    ]

    assert len(records) == total

    indexes = {
        record["event"]["index"]
        for record in records
    }

    assert indexes == set(range(total))


def test_audit_fsync_failure(
    audit_path,
    monkeypatch
):
    audit = Audit(audit_path)

    def failing_fsync(fd):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(
        "secureclaw.core.os.fsync",
        failing_fsync
    )

    with pytest.raises(
        AuditError,
        match="audit append failed"
    ):
        audit.append({"event": "failure"})


def test_audit_file_open_failure(audit_path):
    audit_path.mkdir()

    audit = Audit(audit_path)

    assert audit.verify() is False

    with pytest.raises(
        AuditError,
        match="audit append failed"
    ):
        audit.append({"event": "failure"})



# Phase 12E.3F.2 — Execution lifecycle reconciliation

def phase12e3f2_event(kind, execution_id="a" * 32, **changes):
    event = {
        "event": kind,
        "execution_id": execution_id,
        "agent_id": "agent-test",
        "model_id": "model-test",
        "model_digest": "b" * 64,
        "action": "read_file",
        "resource": "public.txt",
        "workflow": "test-workflow",
        "session_id": "test-session",
        "supervisor": {},
    }

    if kind == "execution_result":
        event.update({
            "allowed": True,
            "executed": True,
            "outcome": "success",
            "reason": "test result",
            "quarantined": False,
        })

    event.update(changes)
    return event


def test_phase12e3f2_complete_lifecycle(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))
    audit.append(phase12e3f2_event("execution_result"))

    assert audit.reconcile_executions() == {
        "integrity_verified": True,
        "complete": True,
        "unmatched_intents": [],
        "issues": [],
    }


def test_phase12e3f2_unmatched_intent(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    assert audit.verify() is True

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]


@pytest.mark.parametrize(
    "events,expected_code",
    [
        (
            ["execution_intent", "execution_intent"],
            "duplicate_intent",
        ),
        (
            [
                "execution_intent",
                "execution_result",
                "execution_result",
            ],
            "duplicate_result",
        ),
        (
            ["execution_result"],
            "orphaned_result",
        ),
        (
            ["execution_result", "execution_intent"],
            "orphaned_result",
        ),
    ],
)
def test_phase12e3f2_invalid_lifecycle(
    audit_path, events, expected_code
):
    audit = Audit(audit_path)

    for kind in events:
        audit.append(phase12e3f2_event(kind))

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False

    assert expected_code in {
        issue["code"] for issue in report["issues"]
    }


@pytest.mark.parametrize(
    "field",
    [
        "agent_id",
        "model_id",
        "model_digest",
        "action",
        "resource",
        "workflow",
        "session_id",
        "supervisor",
    ],
)
def test_phase12e3f2_metadata_mismatch(audit_path, field):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    audit.append(
        phase12e3f2_event(
            "execution_result",
            **{field: "different"},
        )
    )

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["issues"][0]["code"] == "metadata_mismatch"


@pytest.mark.parametrize(
    "execution_id",
    [None, "", 123, "invalid", "z" * 32],
)
def test_phase12e3f2_invalid_identifier(
    audit_path, execution_id
):
    audit = Audit(audit_path)

    audit.append(
        phase12e3f2_event(
            "execution_intent",
            execution_id=execution_id,
        )
    )

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["issues"][0]["code"] == "invalid_execution_id"


def test_phase12e3f2_denied_request(audit_path):
    audit = Audit(audit_path)

    audit.append(
        phase12e3f2_event(
            "execution_result",
            execution_id=None,
            allowed=False,
            executed=False,
            outcome="security_violation",
        )
    )

    assert audit.reconcile_executions()["complete"] is True


def test_phase12e3f2_missing_audit(audit_path):
    audit = Audit(audit_path)

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is False
    assert report["complete"] is False
    assert not audit_path.exists()


def test_phase12e3f2_corrupted_audit(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    with audit_path.open("ab") as file:
        file.write(b"corrupted record")

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is False
    assert report["complete"] is False
    assert report["unmatched_intents"] == []


def test_phase12e3f2_read_only(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    before = audit_path.read_bytes()

    first = audit.reconcile_executions()
    second = audit.reconcile_executions()

    assert first == second
    assert audit_path.read_bytes() == before


def test_phase12e3f2_interleaved_executions(audit_path):
    audit = Audit(audit_path)

    for execution_id in ("a" * 32, "c" * 32):
        audit.append(
            phase12e3f2_event(
                "execution_intent",
                execution_id,
            )
        )

    audit.append(
        phase12e3f2_event(
            "execution_result",
            "c" * 32,
        )
    )

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]

    audit.append(
        phase12e3f2_event(
            "execution_result",
            "a" * 32,
        )
    )

    assert audit.reconcile_executions()["complete"] is True


def test_phase12e3f2_missing_metadata(audit_path):
    audit = Audit(audit_path)

    event = phase12e3f2_event("execution_intent")
    del event["session_id"]

    audit.append(event)

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["issues"][0]["code"] == (
        "missing_execution_metadata"
    )


def test_phase12e3f2_invalid_result_authorization(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    audit.append(
        phase12e3f2_event(
            "execution_result",
            allowed=False,
        )
    )

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["issues"][0]["code"] == (
        "invalid_result_authorization"
    )


def test_phase12e3f2_unrelated_audit_events(audit_path):
    audit = Audit(audit_path)

    audit.append({"event": "unrelated_event"})

    assert audit.reconcile_executions()["complete"] is True


# Phase 12E.3F.3A — Reconciliation semantic validation


@pytest.mark.parametrize(
    "allowed,executed,outcome",
    [
        (True, True, "success"),
        (True, False, "security_violation"),
        (True, False, "operational_failure"),
        (False, False, "security_violation"),
        (False, False, "operational_failure"),
    ],
)
def test_phase12e3f3a_valid_outcomes(
    audit_path, allowed, executed, outcome
):
    audit = Audit(audit_path)
    execution_id = "a" * 32 if allowed else None

    if allowed:
        audit.append(
            phase12e3f2_event(
                "execution_intent", execution_id
            )
        )

    audit.append(
        phase12e3f2_event(
            "execution_result",
            execution_id,
            allowed=allowed,
            executed=executed,
            outcome=outcome,
        )
    )

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is True
    assert report["issues"] == []
    assert report["unmatched_intents"] == []


@pytest.mark.parametrize(
    "changes,expected_code",
    [
        ({"allowed": 1}, "invalid_result_boolean"),
        ({"allowed": 0}, "invalid_result_boolean"),
        ({"allowed": None}, "invalid_result_boolean"),
        ({"executed": 1}, "invalid_result_boolean"),
        ({"executed": 0}, "invalid_result_boolean"),
        ({"executed": "true"}, "invalid_result_boolean"),
        ({"allowed": False}, "invalid_result_authorization"),
        ({"outcome": "unknown"}, "invalid_result_outcome"),
        ({"outcome": None}, "invalid_result_outcome"),
        ({"outcome": []}, "invalid_result_outcome"),
        ({"executed": False}, "inconsistent_result_outcome"),
        (
            {"outcome": "security_violation"},
            "inconsistent_result_outcome",
        ),
        (
            {"outcome": "operational_failure"},
            "inconsistent_result_outcome",
        ),
        ({"reason": None}, "invalid_result_reason"),
        ({"reason": 123}, "invalid_result_reason"),
        ({"quarantined": 1}, "invalid_result_quarantine"),
        ({"quarantined": None}, "invalid_result_quarantine"),
    ],
)
def test_phase12e3f3a_invalid_result(
    audit_path, changes, expected_code
):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))
    audit.append(
        phase12e3f2_event("execution_result", **changes)
    )

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]

    assert expected_code in {
        item["code"] for item in report["issues"]
    }


@pytest.mark.parametrize(
    "changes,expected_code",
    [
        (
            {"outcome": "success"},
            "inconsistent_result_outcome",
        ),
        (
            {"executed": True},
            "inconsistent_result_outcome",
        ),
        (
            {"allowed": True},
            "invalid_result_authorization",
        ),
        (
            {"allowed": 0},
            "invalid_result_boolean",
        ),
        (
            {"executed": 0},
            "invalid_result_boolean",
        ),
        (
            {"outcome": "unknown"},
            "invalid_result_outcome",
        ),
    ],
)
def test_phase12e3f3a_invalid_denial(
    audit_path, changes, expected_code
):
    audit = Audit(audit_path)

    fields = {
        "allowed": False,
        "executed": False,
        "outcome": "security_violation",
    }
    fields.update(changes)

    audit.append(
        phase12e3f2_event(
            "execution_result",
            execution_id=None,
            **fields,
        )
    )

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False

    assert expected_code in {
        item["code"] for item in report["issues"]
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("agent_id", None),
        ("model_id", 123),
        ("model_digest", []),
        ("action", ""),
        ("resource", {}),
        ("workflow", None),
        ("session_id", ""),
        ("supervisor", "invalid"),
    ],
)
def test_phase12e3f3a_invalid_metadata(
    audit_path, field, value
):
    audit = Audit(audit_path)

    audit.append(
        phase12e3f2_event(
            "execution_intent",
            **{field: value},
        )
    )

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False

    assert "invalid_execution_metadata" in {
        item["code"] for item in report["issues"]
    }


@pytest.mark.parametrize(
    "field",
    ["allowed", "executed", "outcome", "reason", "quarantined"],
)
def test_phase12e3f3a_missing_result_field(audit_path, field):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))

    result = phase12e3f2_event("execution_result")
    del result[field]

    audit.append(result)

    report = audit.reconcile_executions()

    assert report["integrity_verified"] is True
    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]


def test_phase12e3f3a_result_before_intent(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_result"))
    audit.append(phase12e3f2_event("execution_intent"))

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]


def test_phase12e3f3a_metadata_mismatch_unresolved(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))
    audit.append(
        phase12e3f2_event(
            "execution_result",
            resource="different.txt",
        )
    )

    report = audit.reconcile_executions()

    assert report["complete"] is False
    assert report["unmatched_intents"] == ["a" * 32]


def test_phase12e3f3a_denial_nullable_metadata(audit_path):
    audit = Audit(audit_path)

    audit.append(
        phase12e3f2_event(
            "execution_result",
            execution_id=None,
            allowed=False,
            executed=False,
            outcome="security_violation",
            workflow=None,
            session_id=None,
            supervisor=None,
        )
    )

    assert audit.reconcile_executions()["complete"] is True


def test_phase12e3f3a_denial_missing_metadata(audit_path):
    audit = Audit(audit_path)

    event = phase12e3f2_event(
        "execution_result",
        execution_id=None,
        allowed=False,
        executed=False,
        outcome="security_violation",
    )

    del event["agent_id"]
    audit.append(event)

    report = audit.reconcile_executions()

    assert report["complete"] is False

    assert "missing_execution_metadata" in {
        item["code"] for item in report["issues"]
    }


def test_phase12e3f3a_invalid_result_read_only(audit_path):
    audit = Audit(audit_path)

    audit.append(phase12e3f2_event("execution_intent"))
    audit.append(
        phase12e3f2_event(
            "execution_result",
            outcome="invalid",
        )
    )

    before = audit_path.read_bytes()

    first = audit.reconcile_executions()
    second = audit.reconcile_executions()

    assert first == second
    assert first["complete"] is False
    assert audit_path.read_bytes() == before
