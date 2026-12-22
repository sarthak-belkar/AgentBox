"""Typed control and validation exceptions for AgentBox."""


class AgentBoxError(Exception):
    """Base exception for AgentBox control and infrastructure errors."""


class BudgetTimeoutError(AgentBoxError):
    """Raised when a run exceeds its configured wall-clock or call budget."""


class RunCancelledError(AgentBoxError):
    """Raised when a run is cancelled via signal or cancel_event."""


class SandboxInfraError(AgentBoxError):
    """Raised when Docker or host sandbox infrastructure fails."""


class ConfigValidationError(AgentBoxError):
    """Raised when CLI arguments, task.json, or policy.yaml are invalid."""
