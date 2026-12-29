# Author:     Maxime Petazzoni
#             maxime.petazzoni@bulix.org
#
# This file is part of pTFTPd.
#
# pTFTPd is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# pTFTPd is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with pTFTPd.  If not, see <http://www.gnu.org/licenses/>.

"""Generic, zero-dependency, table-driven finite state machine core.

Construct a :class:`TransitionTable` once (typically at module import time) to
validate all state-machine invariants up front, then instantiate lightweight
:class:`StateMachine` instances backed by that immutable table in O(1) time.
"""

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any, Generic, TypeVar

S = TypeVar("S")
E = TypeVar("E")

_EMPTY_EVENTS: frozenset[Any] = frozenset()

__all__ = [
    "InvalidTransitionError",
    "StateMachine",
    "TransitionTable",
]


class InvalidTransitionError(ValueError):
    """Raised when an event is not allowed in the current state."""

    def __init__(self, state: Any, event: Any, message: str | None = None) -> None:
        self.state = state
        self.event = event
        if message is None:
            message = f"Invalid transition from {state!r} on event {event!r}"
        super().__init__(message)


class TransitionTable(Generic[S, E]):
    """Immutable, pre-validated state transition table.

    Validating the table once at import time keeps per-instance
    :class:`StateMachine` construction O(1) with zero reflection overhead.
    """

    __slots__ = (
        "_allowed_by_state",
        "_explicit_states",
        "_states",
        "_terminal_states",
        "_transitions",
        "_transitions_view",
    )

    def __init__(
        self,
        transitions: Mapping[tuple[S, E], S],
        *,
        states: Iterable[S] | None = None,
        terminal_states: Iterable[S] = (),
    ):
        terminal_set = frozenset(terminal_states)
        explicit_states = frozenset(states) if states is not None else None

        if explicit_states is not None:
            unknown_terminal = terminal_set - explicit_states
            if unknown_terminal:
                bad = ", ".join(repr(st) for st in sorted(unknown_terminal, key=repr))
                raise ValueError(f"Unknown terminal state(s): {bad}")

        copied, inferred_states, allowed_by_state = self._validate_transitions(
            transitions, explicit_states, terminal_set
        )

        self._transitions: dict[tuple[S, E], S] = copied
        self._transitions_view: Mapping[tuple[S, E], S] = MappingProxyType(copied)
        self._explicit_states: frozenset[S] | None = explicit_states
        self._terminal_states: frozenset[S] = terminal_set
        self._states: frozenset[S] = (
            explicit_states
            if explicit_states is not None
            else frozenset(inferred_states | terminal_set)
        )
        self._allowed_by_state: dict[S, frozenset[E]] = {
            st: frozenset(events) for st, events in allowed_by_state.items()
        }

    @staticmethod
    def _validate_transitions(
        transitions: Mapping[tuple[S, E], S],
        explicit_states: frozenset[S] | None,
        terminal_set: frozenset[S],
    ) -> tuple[dict[tuple[S, E], S], set[S], dict[S, set[E]]]:
        copied: dict[tuple[S, E], S] = {}
        inferred_states: set[S] = set()
        allowed_by_state: dict[S, set[E]] = {}

        for key, target in transitions.items():
            if not isinstance(key, tuple) or len(key) != 2:
                raise ValueError(
                    f"Transition key must be a (state, event) pair, got {key!r}"
                )
            source, event = key
            if explicit_states is not None:
                if source not in explicit_states:
                    raise ValueError(f"Unknown source state {source!r}")
                if target not in explicit_states:
                    raise ValueError(f"Unknown target state {target!r}")
            if source in terminal_set:
                raise ValueError(
                    f"Terminal state {source!r} must not have outgoing transitions"
                )
            copied[(source, event)] = target
            inferred_states.add(source)
            inferred_states.add(target)
            allowed_by_state.setdefault(source, set()).add(event)

        return copied, inferred_states, allowed_by_state

    @property
    def states(self) -> frozenset[S]:
        return self._states

    @property
    def terminal_states(self) -> frozenset[S]:
        return self._terminal_states

    @property
    def transitions(self) -> Mapping[tuple[S, E], S]:
        return self._transitions_view

    def validate_state(self, state: S) -> None:
        if (
            self._explicit_states is not None or self._states
        ) and state not in self._states:
            raise ValueError(f"Unknown initial state {state!r}")

    def is_terminal(self, state: S) -> bool:
        return state in self._terminal_states

    def can(self, state: S, event: E) -> bool:
        return (state, event) in self._transitions

    def next_state(self, state: S, event: E) -> S:
        try:
            return self._transitions[(state, event)]
        except KeyError:
            raise InvalidTransitionError(state, event) from None

    def allowed_events(self, state: S) -> frozenset[E]:
        return self._allowed_by_state.get(state, _EMPTY_EVENTS)


class StateMachine(Generic[S, E]):
    """Lightweight table-driven state machine instance."""

    __slots__ = ("_state", "_table")

    def __init__(
        self,
        initial: S,
        transitions: TransitionTable[S, E] | Mapping[tuple[S, E], S],
        *,
        states: Iterable[S] | None = None,
        terminal_states: Iterable[S] | None = None,
    ):
        if isinstance(transitions, TransitionTable):
            if states is not None or terminal_states is not None:
                raise ValueError(
                    "states and terminal_states cannot be passed with a TransitionTable"
                )
            table = transitions
        else:
            table = TransitionTable(
                transitions,
                states=states,
                terminal_states=() if terminal_states is None else terminal_states,
            )
        table.validate_state(initial)
        self._table: TransitionTable[S, E] = table
        self._state: S = initial

    @property
    def state(self) -> S:
        return self._state

    @property
    def is_terminal(self) -> bool:
        return self._state in self._table._terminal_states

    @property
    def transitions(self) -> Mapping[tuple[S, E], S]:
        return self._table.transitions

    @property
    def table(self) -> TransitionTable[S, E]:
        return self._table

    def can(self, event: E) -> bool:
        return (self._state, event) in self._table._transitions

    def trigger(self, event: E) -> S:
        try:
            next_state = self._table._transitions[(self._state, event)]
        except KeyError:
            raise InvalidTransitionError(self._state, event) from None
        self._state = next_state
        return next_state

    def allowed_events(self) -> frozenset[E]:
        return self._table.allowed_events(self._state)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(state={self._state!r})"
