"""Immutable core schemas for AgentBox."""

from dataclasses import dataclass, field
from typing import Any

SANDBOX_UID = 10001
SANDBOX_GID = 10001
DEFAULT_MAX_WORKSPACE_BYTES = 10485760
MAX_WORKSPACE_ENTRIES = 100_000


@dataclass(frozen=True)
class ToolCall:
    """A single tool invocation requested by a model turn."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Turn:
    """A single model output turn: either assistant text or a tool call."""

    text: str | None = None
    tool_call: ToolCall | None = None


@dataclass(frozen=True)
class ShellPolicyConfig:
    """Shell tool allowlist configuration."""

    allowed_commands: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolsPolicyConfig:
    """Tool-level policy configuration."""

    allowed: tuple[str, ...] = ()
    shell: ShellPolicyConfig = field(default_factory=ShellPolicyConfig)
    require_approval: tuple[str, ...] = ()


@dataclass(frozen=True)
class BudgetConfig:
    """Per-run execution budget limits."""

    max_tool_calls: int
    max_seconds: float
    max_workspace_bytes: int | None = None


@dataclass(frozen=True)
class PolicyConfig:
    """Top-level policy configuration parsed from policy.yaml."""

    tools: ToolsPolicyConfig
    budget: BudgetConfig


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of evaluating a tool call against PolicyConfig."""

    decision: str
    reason: str
    argv: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ApprovalOutcome:
    """Outcome of operator approval check."""

    decision: str
    reason: str


@dataclass(frozen=True)
class TraceEvent:
    """Single 1-based monotonic event in trace.json."""

    step: int
    type: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to the trace.json step dictionary format."""
        return {"step": self.step, "type": self.type, **self.payload}
