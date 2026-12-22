"""Wall-clock and tool-call budget enforcement for AgentBox."""

from collections.abc import Callable
import time

from agentbox.core.exceptions import BudgetTimeoutError
from agentbox.core.schemas import BudgetConfig


class BudgetTracker:
    """Tracks per-run wall-clock and tool-call consumption against BudgetConfig."""

    def __init__(
        self,
        budget: BudgetConfig,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._budget = budget
        self._clock = clock
        self._start_time = clock()
        self._tool_calls = 0

    @property
    def tool_calls(self) -> int:
        """Number of tool calls consumed so far."""
        return self._tool_calls

    def remaining_seconds(self) -> float:
        """Return remaining wall-clock seconds, clamped at 0.0."""
        elapsed = self._clock() - self._start_time
        remaining = float(self._budget.max_seconds) - elapsed
        return remaining if remaining > 0.0 else 0.0

    def check_time(self) -> None:
        """Raise BudgetTimeoutError if the wall-clock budget is exhausted."""
        if self.remaining_seconds() <= 0.0:
            raise BudgetTimeoutError(
                f"wall-clock budget of {self._budget.max_seconds}s exceeded"
            )

    def check_and_consume(self) -> None:
        """Verify wall-clock and call-count budgets before consuming one tool call."""
        self.check_time()
        if self._tool_calls >= self._budget.max_tool_calls:
            raise BudgetTimeoutError(
                f"tool call budget of {self._budget.max_tool_calls} exceeded"
            )
        self._tool_calls += 1
