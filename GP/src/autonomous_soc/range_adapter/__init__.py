"""Range adapter module for Cyber Range integration.

This module provides the RangeAdapterPort contract and HTTPRangeAdapter
implementation for connecting the Autonomous SOC to a separate Mini-Enterprise
Cyber Range.

The Cyber Range is a SEPARATE system - this module only defines the SOC side
of the integration contract.
"""

from autonomous_soc.range_adapter.port import RangeAdapterPort, RangeEvent
from autonomous_soc.range_adapter.http_client import HTTPRangeAdapter

__all__ = [
    "RangeAdapterPort",
    "RangeEvent",
    "HTTPRangeAdapter",
]
