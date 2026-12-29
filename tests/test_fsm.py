"""Unit tests for ptftplib.fsm (generic table-driven state machine core)."""

from enum import Enum

import pytest

from ptftplib.fsm import InvalidTransitionError, StateMachine, TransitionTable


class _State(Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    DONE = "done"
    FAILED = "failed"


class _Event(Enum):
    START = "start"
    PAUSE = "pause"
    RESUME = "resume"
    FINISH = "finish"
    FAIL = "fail"


_TABLE = TransitionTable(
    {
        (_State.IDLE, _Event.START): _State.RUNNING,
        (_State.IDLE, _Event.FAIL): _State.FAILED,
        (_State.RUNNING, _Event.PAUSE): _State.PAUSED,
        (_State.RUNNING, _Event.FINISH): _State.DONE,
        (_State.RUNNING, _Event.FAIL): _State.FAILED,
        (_State.PAUSED, _Event.RESUME): _State.RUNNING,
        (_State.PAUSED, _Event.FAIL): _State.FAILED,
    },
    states=_State,
    terminal_states=(_State.DONE, _State.FAILED),
)


def test_valid_transitions_and_terminal_state():
    fsm = StateMachine(_State.IDLE, _TABLE)
    assert fsm.state is _State.IDLE
    assert not fsm.is_terminal
    assert fsm.can(_Event.START)
    assert fsm.can(_Event.FAIL)
    assert not fsm.can(_Event.FINISH)
    assert fsm.allowed_events() == frozenset({_Event.START, _Event.FAIL})
    assert "IDLE" in repr(fsm)

    assert fsm.trigger(_Event.START) is _State.RUNNING
    assert fsm.state is _State.RUNNING
    assert fsm.allowed_events() == frozenset({_Event.PAUSE, _Event.FINISH, _Event.FAIL})

    assert fsm.trigger(_Event.PAUSE) is _State.PAUSED
    assert fsm.allowed_events() == frozenset({_Event.RESUME, _Event.FAIL})

    assert fsm.trigger(_Event.RESUME) is _State.RUNNING
    assert fsm.trigger(_Event.FINISH) is _State.DONE
    assert fsm.is_terminal
    assert fsm.allowed_events() == frozenset()
    for event in _Event:
        assert not fsm.can(event)


def test_invalid_transition_raises_with_state_and_event_and_preserves_state():
    fsm = StateMachine(_State.IDLE, _TABLE)
    with pytest.raises(InvalidTransitionError) as excinfo:
        fsm.trigger(_Event.FINISH)
    err = excinfo.value
    assert isinstance(err, ValueError)
    assert err.state is _State.IDLE
    assert err.event is _Event.FINISH
    assert "IDLE" in str(err)
    assert "FINISH" in str(err)
    assert fsm.state is _State.IDLE

    # Terminal state rejects every event.
    fsm.trigger(_Event.FAIL)
    assert fsm.is_terminal
    for event in _Event:
        with pytest.raises(InvalidTransitionError) as term_exc:
            fsm.trigger(event)
        assert term_exc.value.state is _State.FAILED
        assert term_exc.value.event is event
    assert fsm.state is _State.FAILED


def test_transition_table_reuse_isolates_instances_and_is_read_only():
    fsm1 = StateMachine(_State.IDLE, _TABLE)
    fsm2 = StateMachine(_State.IDLE, _TABLE)
    assert fsm1.table is _TABLE
    assert fsm2.table is _TABLE

    fsm1.trigger(_Event.START)
    assert fsm1.state is _State.RUNNING
    assert fsm2.state is _State.IDLE

    # Read-only view cannot be mutated.
    with pytest.raises(TypeError):
        fsm1.transitions[(_State.DONE, _Event.START)] = _State.RUNNING
    with pytest.raises(TypeError):
        _TABLE.transitions[(_State.DONE, _Event.START)] = _State.RUNNING

    # Mutating the dict originally passed to StateMachine does not affect the machine.
    raw = {("a", "go"): "b"}
    fsm3 = StateMachine("a", raw, terminal_states=("b",))
    raw[("b", "back")] = "a"
    assert ("b", "back") not in fsm3.transitions
    assert fsm3.trigger("go") == "b"
    assert fsm3.is_terminal
    with pytest.raises(InvalidTransitionError):
        fsm3.trigger("back")


def test_transition_table_validation_errors():
    # Unknown source state.
    with pytest.raises(ValueError, match="Unknown source state"):
        TransitionTable(
            {("ghost", "go"): "b"},
            states=("a", "b"),
        )

    # Unknown target state.
    with pytest.raises(ValueError, match="Unknown target state"):
        TransitionTable(
            {("a", "go"): "ghost"},
            states=("a", "b"),
        )

    # Unknown terminal state.
    with pytest.raises(ValueError, match="Unknown terminal state"):
        TransitionTable(
            {("a", "go"): "b"},
            states=("a", "b"),
            terminal_states=("ghost",),
        )

    # Outgoing transition from a terminal state.
    with pytest.raises(ValueError, match="Terminal state"):
        TransitionTable(
            {("a", "go"): "b", ("b", "again"): "a"},
            states=("a", "b"),
            terminal_states=("b",),
        )

    # Malformed transition key.
    with pytest.raises(ValueError, match="pair"):
        TransitionTable({"not-a-pair": "b"})

    # Unknown initial state when states are explicit or inferred from transitions.
    with pytest.raises(ValueError, match="Unknown initial state"):
        StateMachine("ghost", _TABLE)
    with pytest.raises(ValueError, match="Unknown initial state"):
        StateMachine("ghost", {("a", "go"): "b"}, states=("a", "b"))
    with pytest.raises(ValueError, match="Unknown initial state"):
        StateMachine("typo", TransitionTable({("s0", "e1"): "s1"}))
    with pytest.raises(ValueError, match="Unknown initial state"):
        StateMachine("typo", {("s0", "e1"): "s1"})

    # Passing states or terminal_states alongside an existing TransitionTable is rejected,
    # including empty tuples or empty generators; default None is allowed.
    assert StateMachine(_State.IDLE, _TABLE, terminal_states=None).state is _State.IDLE
    with pytest.raises(ValueError, match="TransitionTable"):
        StateMachine(_State.IDLE, _TABLE, states=_State)
    with pytest.raises(ValueError, match="TransitionTable"):
        StateMachine(_State.IDLE, _TABLE, terminal_states=(_State.DONE,))
    with pytest.raises(ValueError, match="TransitionTable"):
        StateMachine(_State.IDLE, _TABLE, terminal_states=())
    with pytest.raises(ValueError, match="TransitionTable"):
        StateMachine(_State.IDLE, _TABLE, terminal_states=(s for s in ()))


def test_transition_table_helper_methods_and_inferred_states():
    table = TransitionTable({("s0", "e1"): "s1"}, terminal_states=("s1",))
    assert table.states == frozenset({"s0", "s1"})
    assert table.terminal_states == frozenset({"s1"})
    assert not table.is_terminal("s0")
    assert table.is_terminal("s1")
    assert table.can("s0", "e1")
    assert not table.can("s1", "e1")
    assert table.next_state("s0", "e1") == "s1"
    with pytest.raises(InvalidTransitionError) as excinfo:
        table.next_state("s1", "e1")
    assert excinfo.value.state == "s1"
    assert excinfo.value.event == "e1"
    assert table.allowed_events("s0") == frozenset({"e1"})
    assert table.allowed_events("s1") == frozenset()
