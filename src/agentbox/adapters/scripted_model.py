"""Deterministic ScriptedModel adapter reading turns from task.json script."""

from typing import Any

from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.schemas import ToolCall, Turn


class ScriptedModel:
    """Replays a pre-defined list of turns from task.json."""

    def __init__(self, script: list[dict[str, Any]]) -> None:
        if not isinstance(script, list):
            raise ConfigValidationError("'script' in task.json must be a list")
        self._turns: list[Turn] = []
        for idx, entry in enumerate(script):
            if not isinstance(entry, dict):
                raise ConfigValidationError(f"script[{idx}] must be an object")
            if "text" in entry and "tool_call" in entry:
                raise ConfigValidationError(
                    f"script[{idx}] must not contain both 'text' and 'tool_call'"
                )
            if "text" in entry:
                self._turns.append(Turn(text=str(entry["text"])))
            elif "tool_call" in entry:
                tc = entry["tool_call"]
                if not isinstance(tc, dict) or "name" not in tc:
                    raise ConfigValidationError(
                        f"script[{idx}].tool_call must be an object with 'name'"
                    )
                args = tc.get("args", {})
                if not isinstance(args, dict):
                    raise ConfigValidationError(
                        f"script[{idx}].tool_call.args must be an object"
                    )
                self._turns.append(
                    Turn(tool_call=ToolCall(name=str(tc["name"]), args=dict(args)))
                )
            else:
                raise ConfigValidationError(
                    f"script[{idx}] must contain either 'text' or 'tool_call'"
                )
        self._index = 0

    def next_turn(self, task: str, history: list[dict[str, Any]]) -> Turn | None:
        """Return the next scripted turn, or None when the script is exhausted."""
        if self._index >= len(self._turns):
            return None
        turn = self._turns[self._index]
        self._index += 1
        return turn
