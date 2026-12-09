
"""Tests for persistent agent security state."""

from secureclaw.security_state import SecurityState


def test_initial_security_state(tmp_path):

    state = SecurityState(
        tmp_path / "security.sqlite"
    )

    assert state.get_state("agent1") == {
        "agent_id": "agent1",
        "violation_count": 0,
        "quarantined": False,
    }

    state.close()


def test_three_denials_trigger_quarantine(tmp_path):

    state = SecurityState(
        tmp_path / "security.sqlite"
    )

    assert state.record("agent1", False) is False
    assert state.record("agent1", False) is False
    assert state.record("agent1", False) is True

    assert state.is_quarantined("agent1") is True

    state.close()


def test_success_resets_violation_count(tmp_path):

    state = SecurityState(
        tmp_path / "security.sqlite"
    )

    state.record("agent1", False)
    state.record("agent1", False)

    assert state.record("agent1", True) is False

    assert state.get_state(
        "agent1"
    )["violation_count"] == 0

    state.close()


def test_violation_count_survives_restart(tmp_path):

    path = tmp_path / "security.sqlite"

    state = SecurityState(path)

    state.record("agent1", False)
    state.record("agent1", False)

    state.close()

    restarted = SecurityState(path)

    assert restarted.get_state(
        "agent1"
    )["violation_count"] == 2

    assert restarted.record("agent1", False) is True

    restarted.close()


def test_quarantine_survives_restart(tmp_path):

    path = tmp_path / "security.sqlite"

    state = SecurityState(path)

    for _ in range(3):
        state.record("agent1", False)

    state.close()

    restarted = SecurityState(path)

    assert restarted.is_quarantined("agent1") is True

    restarted.close()


def test_quarantined_agent_cannot_reset_state(tmp_path):

    state = SecurityState(
        tmp_path / "security.sqlite"
    )

    for _ in range(3):
        state.record("agent1", False)

    assert state.record("agent1", True) is True

    assert state.is_quarantined("agent1") is True

    state.close()


def test_agents_have_independent_security_state(tmp_path):

    state = SecurityState(
        tmp_path / "security.sqlite"
    )

    for _ in range(3):
        state.record("agent1", False)

    assert state.is_quarantined("agent1") is True
    assert state.is_quarantined("agent2") is False

    assert state.record("agent2", True) is False

    state.close()
