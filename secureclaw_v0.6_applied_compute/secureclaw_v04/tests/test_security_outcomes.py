import pytest

from secureclaw.security_state import SecurityState


@pytest.fixture
def state(tmp_path):
    security = SecurityState(
        tmp_path / "security.sqlite",
        threshold=3,
    )

    yield security

    security.close()


def test_operational_failure_does_not_increment(state):

    assert state.record_outcome(
        "agent1", "operational_failure"
    ) is False

    assert state.get_state(
        "agent1"
    )["violation_count"] == 0


def test_repeated_operational_failures(state):

    for _ in range(10):
        assert state.record_outcome(
            "agent1", "operational_failure"
        ) is False

    assert not state.is_quarantined("agent1")


def test_operational_failure_preserves_violations(state):

    state.record_outcome(
        "agent1", "security_violation"
    )

    state.record_outcome(
        "agent1", "operational_failure"
    )

    assert state.get_state(
        "agent1"
    )["violation_count"] == 1


def test_security_violations_trigger_quarantine(state):

    for _ in range(2):
        assert state.record_outcome(
            "agent1", "security_violation"
        ) is False

    assert state.record_outcome(
        "agent1", "security_violation"
    ) is True


def test_success_resets_violations(state):

    state.record_outcome(
        "agent1", "security_violation"
    )

    state.record_outcome(
        "agent1", "success"
    )

    assert state.get_state(
        "agent1"
    )["violation_count"] == 0


def test_operational_failure_cannot_clear_quarantine(state):

    for _ in range(3):
        state.record_outcome(
            "agent1", "security_violation"
        )

    assert state.record_outcome(
        "agent1", "operational_failure"
    ) is True

    assert state.is_quarantined("agent1")


def test_success_cannot_clear_quarantine(state):

    for _ in range(3):
        state.record_outcome(
            "agent1", "security_violation"
        )

    assert state.record_outcome(
        "agent1", "success"
    ) is True


def test_unknown_outcome_rejected(state):

    with pytest.raises(
        ValueError,
        match="unknown security outcome",
    ):
        state.record_outcome(
            "agent1", "unknown"
        )


def test_outcome_persistence(tmp_path):

    path = tmp_path / "security.sqlite"

    first = SecurityState(path)

    first.record_outcome(
        "agent1", "security_violation"
    )

    first.record_outcome(
        "agent1", "operational_failure"
    )

    first.close()

    second = SecurityState(path)

    try:
        assert second.get_state(
            "agent1"
        )["violation_count"] == 1

        assert not second.is_quarantined(
            "agent1"
        )
    finally:
        second.close()


def test_backward_compatible_record(state):

    state.record("agent1", False)

    assert state.get_state(
        "agent1"
    )["violation_count"] == 1

    state.record("agent1", True)

    assert state.get_state(
        "agent1"
    )["violation_count"] == 0


def test_invalid_boolean_rejected(state):

    with pytest.raises(ValueError):
        state.record("agent1", "false")
