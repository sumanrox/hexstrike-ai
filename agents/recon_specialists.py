from abc import ABC, abstractmethod
import os
import logging

logger = logging.getLogger(__name__)

class ReconSpecialist(ABC):
    def __init__(self, mcp_client=None):
        self.mcp_client = mcp_client
        self.tools = []
        # Load API keys from environment
        self.api_keys = {
            "shodan": os.getenv("SHODAN_API_KEY"),
            "censys_id": os.getenv("CENSYS_API_ID"),
            "securitytrails": os.getenv("SECURITYTRAILS_API"),
            "virustotal": os.getenv("VT_API_KEY") or os.getenv("VT_APIKEY"),
            "binaryedge": os.getenv("BINARYEDGE"),
            "leakix": os.getenv("LEAKIX"),
            "intelx": os.getenv("INTELX"),
            "urlscan": os.getenv("URLSCAN")
        }

    @abstractmethod
    async def run(self, target: str):
        pass

class SubdomainSpecialist(ReconSpecialist):
    def __init__(self, mcp_client=None):
        super().__init__(mcp_client)
        self.tools = ["subfinder", "assetfinder", "chaos"]

    async def run(self, target: str):
        logger.info(f"🔍 Enumerating subdomains for {target}")
        subdomains = []
        if self.mcp_client:
            # Placeholder for actual tool calls via MCP
            pass
        return subdomains

class DiscoverySpecialist(ReconSpecialist):
    def __init__(self, mcp_client=None):
        super().__init__(mcp_client)
        self.tools = ["dnsx", "httpx", "nmap"]

    async def run(self, target: str):
        logger.info(f"🌐 Probing live hosts for {target}")
        hosts = []
        if self.mcp_client:
            # Placeholder for actual tool calls via MCP
            pass
        return hosts

class WebSpecialist(ReconSpecialist):
    def __init__(self, mcp_client=None):
        super().__init__(mcp_client)
        self.tools = ["katana", "waybackurls", "gau", "gf"]

    async def run(self, target: str):
        logger.info(f"🕸️ Crawling web assets for {target}")
        urls = []
        if self.mcp_client:
            # Placeholder for crawling
            pass
        return urls

    async def pivot_via_ssrf(self, ssrf_url: str, internal_target: str = "127.0.0.1"):
        """Automatically probe internal services via a discovered SSRF endpoint."""
        logger.info(f"🔗 Attempting SSRF Pivot: {ssrf_url} -> {internal_target}")
        
        common_ports = [80, 443, 8080, 8443, 445, 3389]
        discoveries = []
        
        if self.mcp_client:
            for port in common_ports:
                # Construct SSRF probe URL
                # This logic is simplified; real logic would detect parameter format
                probe_url = ssrf_url.replace("REPLACE_ME", f"http://{internal_target}:{port}")
                
                # Use httpx to probe through the SSRF
                # We use run_shell_command to call the MCP tool if needed
                cmd = f"httpx -u '{probe_url}' -status-code -title -silent"
                result = await self.mcp_client.run_shell_command(cmd)
                
                if result.get("success"):
                    stdout = result.get("stdout", "")
                    if "200" in stdout or "401" in stdout or "403" in stdout:
                        logger.info(f"🎯 Discovered internal service via SSRF: {internal_target}:{port}")
                        discoveries.append({"ip": internal_target, "port": port, "stdout": stdout})
                        
        return discoveries

class VulnSpecialist(ReconSpecialist):
    def __init__(self, mcp_client=None):
        super().__init__(mcp_client)
        self.tools = ["nuclei"]

    async def run(self, target: str):
        logger.info(f"🛡️ Running vulnerability scans for {target}")
        vulns = []
        if self.mcp_client:
            # Placeholder for nuclei
            pass
        return vulns
