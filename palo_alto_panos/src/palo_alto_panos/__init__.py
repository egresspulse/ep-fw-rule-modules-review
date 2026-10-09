"""Rule module for Palo Alto Networks PAN-OS firewalls.

The package turns a block decision of the Rules Engine into one drop rule on
one PAN-OS firewall, proves the rule is in force, and removes it on request.
`PaloAltoPanosAdapter` implements the plug-in interface of the common
contract; `Context` and the result types are the data that cross it.
"""

from __future__ import annotations

from .adapter import PaloAltoPanosAdapter
from .contract import (
    AuthResult,
    Capabilities,
    Context,
    ContextError,
    Credentials,
    FirewallAdapter,
    HealthResult,
    IncompleteListError,
    ManagedRule,
    ObservedRule,
    Placement,
    RuleResult,
    VendorResponse,
)

__all__ = [
    "AuthResult",
    "Capabilities",
    "Context",
    "ContextError",
    "Credentials",
    "FirewallAdapter",
    "HealthResult",
    "IncompleteListError",
    "ManagedRule",
    "ObservedRule",
    "PaloAltoPanosAdapter",
    "Placement",
    "RuleResult",
    "VendorResponse",
]
