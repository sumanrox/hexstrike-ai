from enum import Enum
import logging
import os
from agents.recon_specialists import (
    SubdomainSpecialist,
    DiscoverySpecialist,
    WebSpecialist,
    VulnSpecialist
)
from agents.recon_brain import ReconBrain
from agents.ad_knowledge_graph import ADKnowledgeGraph, NodeType
from agents.scope_manager import ScopeManager
from hooks.hooks_manager import fire_event, HookEvent

logger = logging.getLogger(__name__)

class ReconPhase(Enum):
    PASSIVE = 0
    ACTIVE = 1
    CRAWL = 2
    ANALYZE = 3
    SCAN = 4
    COMPLETE = 5

class ReconAgent:
    def __init__(self, target: str, mcp_client=None, scope_manager: ScopeManager = None):
        self.target = target
        self.mcp_client = mcp_client
        self.current_phase = ReconPhase.PASSIVE
        self.brain = ReconBrain()
        self.graph = ADKnowledgeGraph(storage_path=f"recon_{target}_graph.json")
        self.scope_manager = scope_manager or ScopeManager(in_scope=[target])
        
        # Load API keys BEFORE initializing specialists
        self._load_api_keys_from_dotfiles()
        
        self.specialists = {
            'subdomain': SubdomainSpecialist(mcp_client),
            'discovery': DiscoverySpecialist(mcp_client),
            'web': WebSpecialist(mcp_client),
            'vuln': VulnSpecialist(mcp_client)
        }
        self.discoveries = {
            "subdomains": [],
            "hosts": [],
            "urls": [],
            "vulnerabilities": []
        }

    async def run(self):
        """Main execution loop for the recon pipeline."""
        logger.info(f"🔭 Starting Recon Campaign for {self.target}")
        fire_event(HookEvent.SESSION_START, target=self.target)
        
        while self.current_phase != ReconPhase.COMPLETE:
            phase = self.current_phase
            logger.info(f"📍 Current Recon Phase: {phase.name}")
            
            try:
                await self.execute_phase()
                # Move to next phase
                self.current_phase = ReconPhase(self.current_phase.value + 1)
            except Exception as e:
                logger.error(f"💥 Error in recon phase {phase.name}: {str(e)}")
                break
                
        fire_event(HookEvent.RECON_COMPLETE, target=self.target)
        logger.info("🏁 Recon Campaign Complete")

    def _load_api_keys_from_dotfiles(self):
        """Attempts to load API keys from the user's dotfiles if environment variable is set."""
        dotfiles_path = os.getenv("DOTFILES") or "/home/spectre/Projects/.dotfiles"
        api_bash = os.path.join(dotfiles_path, "api.bash")
        if os.path.exists(api_bash):
            logger.info(f"🔑 Loading API keys from {api_bash}")
            try:
                import re
                with open(api_bash, "r") as f:
                    content = f.read()
                    matches = re.findall(r'export\s+([A-Z0-9_]+)=["\']?([^"\'\s#\n]+)["\']?', content)
                    for name, value in matches:
                        os.environ[name] = value
            except Exception as e:
                logger.error(f"Failed to load api.bash: {e}")

    async def execute_phase(self):
        """Logic for each phase of the recon pipeline."""
        phase = self.current_phase
        
        if phase == ReconPhase.PASSIVE:
            subs = await self.specialists['subdomain'].run(self.target)
            # Filter by scope
            in_scope_subs = [s for s in subs if self.scope_manager.is_in_scope(s)]
            self.discoveries["subdomains"].extend(in_scope_subs)
            for sub in in_scope_subs:
                self.graph.add_node(sub, NodeType.COMPUTER, {"source": "passive_recon"})
            
        elif phase == ReconPhase.ACTIVE:
            hosts = await self.specialists['discovery'].run(self.target)
            for host in hosts:
                host_url = host.get("url", self.target) if isinstance(host, dict) else host
                if self.scope_manager.is_in_scope(host_url):
                    self.discoveries["hosts"].append(host)
                    self.graph.add_node(host_url, NodeType.COMPUTER, {"source": "active_discovery"})
            
        elif phase == ReconPhase.CRAWL:
            prioritized_hosts = self.brain.prioritize_targets(self.discoveries["hosts"])
            for host in prioritized_hosts[:5]:
                host_url = host.get("url", self.target) if isinstance(host, dict) else host
                if self.scope_manager.is_in_scope(host_url):
                    urls = await self.specialists['web'].run(host_url)
                    self.discoveries["urls"].extend(urls)
                
        elif phase == ReconPhase.ANALYZE:
            logger.info("Analyzing URLs for vulnerability patterns...")
            pass
            
        elif phase == ReconPhase.SCAN:
            if self.scope_manager.is_in_scope(self.target):
                await self.specialists['vuln'].run(self.target)
