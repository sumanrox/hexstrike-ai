import fnmatch
import ipaddress
import logging

logger = logging.getLogger(__name__)

class ScopeManager:
    def __init__(self, in_scope: list = None, out_scope: list = None):
        self.in_scope = in_scope or []
        self.out_scope = out_scope or []

    def is_in_scope(self, target: str) -> bool:
        """Verify if a target (domain or IP) is within the defined scope."""
        # 1. Check Out-of-Scope (Deny-list) first
        for pattern in self.out_scope:
            if fnmatch.fnmatch(target, pattern):
                logger.warning(f"🚫 Target {target} is explicitly OUT-OF-SCOPE (Pattern: {pattern})")
                return False
            
        # 2. Check Domain Wildcards
        for pattern in self.in_scope:
            if fnmatch.fnmatch(target, pattern):
                return True
            
        # 3. Check CIDR Ranges
        try:
            # Try to parse target as IP
            target_ip = ipaddress.ip_address(target)
            for cidr in self.in_scope:
                if "/" in cidr:
                    if target_ip in ipaddress.ip_network(cidr):
                        return True
        except Exception as e:
            # Not an IP or CIDR check failed
            logger.debug(f"ScopeManager: IP check failed for {target}: {e}")
            pass
        
        return False

    def get_scope_summary(self) -> str:
        return f"In-Scope: {len(self.in_scope)} patterns, Out-of-Scope: {len(self.out_scope)} patterns"
