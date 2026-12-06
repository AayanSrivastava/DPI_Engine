"""Blocking rules: by IP address, by application, or by domain."""
import ipaddress
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set

from .classifier import domain_matches


def normalize_ip(value: str) -> str:
    """Canonical text form so '2001:DB8::1' and '2001:db8:0::1' compare equal."""
    return ipaddress.ip_address(value.strip()).compressed


@dataclass
class RuleSet:
    ips: Set[str] = field(default_factory=set)
    apps: Set[str] = field(default_factory=set)        # stored lowercase
    domains: List[str] = field(default_factory=list)

    @classmethod
    def build(cls, ips: Iterable[str] = (), apps: Iterable[str] = (),
              domains: Iterable[str] = ()) -> "RuleSet":
        return cls(
            ips={normalize_ip(i) for i in ips},
            apps={a.strip().lower() for a in apps if a.strip()},
            domains=[d.strip().lower() for d in domains if d.strip()],
        )

    @property
    def empty(self) -> bool:
        return not (self.ips or self.apps or self.domains)

    def ip_reason(self, *addresses: str) -> Optional[str]:
        """Block a flow if either endpoint is in the IP blocklist."""
        for addr in addresses:
            if addr in self.ips:
                return f"ip:{addr}"
        return None

    def match(self, app: Optional[str], domain: Optional[str]) -> Optional[str]:
        """Return a human-readable reason if this app/domain is blocked, else None."""
        if app and app.lower() in self.apps:
            return f"app:{app}"
        if domain:
            for rule in self.domains:
                if domain_matches(domain, rule):
                    return f"domain:{rule}"
        return None
