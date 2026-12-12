"""Range bridge module for Cyber Range integration.

This module provides the range bridge service that connects the Autonomous SOC
to the separate Mini-Enterprise Cyber Range. It handles:

- Range adapter connection and health monitoring
- Event ingestion from range sources
- Threat intelligence import from range
- Contract version negotiation

The Cyber Range is a SEPARATE system - this module only handles the SOC side
of the integration contract.
"""

from autonomous_soc.range_bridge.range_adapter import RangeAdapter
from autonomous_soc.range_adapter.port import RangeAdapterPort, RangeEvent

__all__ = [
    "RangeAdapter",
    "RangeAdapterPort",
    "RangeEvent",
]
