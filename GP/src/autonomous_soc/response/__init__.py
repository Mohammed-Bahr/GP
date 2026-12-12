"""Response engine for the Autonomous SOC platform.

Executes approved response actions with full audit trail, idempotency checking,
and rollback capability. Never executes actions without explicit human approval.
"""

from autonomous_soc.response.adapters import ADAPTER_REGISTRY, get_adapter
from autonomous_soc.response.executor import ResponseExecutor

__all__ = [
    "ResponseExecutor",
    "ADAPTER_REGISTRY",
    "get_adapter",
]
