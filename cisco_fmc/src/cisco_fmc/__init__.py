"""Rule module for Cisco Secure Firewall Management Center.

The module turns one block decision of the Rules Engine into one access
rule in an access control policy of a Management Center, deploys it to the
managed Threat Defense devices, proves the result, and removes it on
request. `CiscoFmcAdapter` implements the plug-in interface of the common
contract (Part A of the statement of work); the vendor part is Part 2.
"""

from .adapter import CiscoFmcAdapter
from .contract import (
    VENDOR_TAG,
    AuthResult,
    Capabilities,
    Context,
    ContextError,
    Credentials,
    FirewallAdapter,
    HealthResult,
    ListResult,
    ManagedRule,
    ObservedRule,
    Placement,
    RuleResult,
    VendorResponse,
)

__all__ = [
    "VENDOR_TAG",
    "AuthResult",
    "Capabilities",
    "CiscoFmcAdapter",
    "Context",
    "ContextError",
    "Credentials",
    "FirewallAdapter",
    "HealthResult",
    "ListResult",
    "ManagedRule",
    "ObservedRule",
    "Placement",
    "RuleResult",
    "VendorResponse",
]
