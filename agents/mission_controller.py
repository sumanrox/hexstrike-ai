import logging
from typing import List
from agents.scope_manager import ScopeManager
from agents.ad_knowledge_graph import ADKnowledgeGraph
from agents.ad_vault import ADVault
from agents.chain_builder_agent import ChainBuilderAgent
from hooks.hooks_manager import get_hook_handler, HookEvent, HookContext

logger = logging.getLogger(__name__)

class MissionController:
    def __init__(self, target: str, in_scope: List[str] = None, out_scope: List[str] = None):
        self.target = target
        self.scope_manager = ScopeManager(in_scope, out_scope)
        self.global_graph = ADKnowledgeGraph(storage_path=f"mission_{target}_graph.json")
        self.global_vault = ADVault(storage_path=f"mission_{target}_vault.json")
        self.chain_builder = ChainBuilderAgent(self.global_graph)
        self.agents = {}
        self.is_running = False
        
        # Register for events
        self.hook_handler = get_hook_handler()
        self._register_listeners()

    def _register_listeners(self):
        """Register listeners for cross-agent orchestration."""
        self.hook_handler.register(HookEvent.RECON_COMPLETE, self.on_recon_complete)
        self.hook_handler.register(HookEvent.CHAIN_DETECTED, self.on_chain_detected)

    async def run_mission(self):
        """Orchestrate the full mission across all agents."""
        logger.info(f"🚩 Mission Started: {self.target}")
        logger.info(f"📏 Scope: {self.scope_manager.get_scope_summary()}")
        self.is_running = True
        
        # 1. Run ReconAgent
        from agents.recon_agent import ReconAgent
        recon = ReconAgent(target=self.target, scope_manager=self.scope_manager)
        recon.graph = self.global_graph
        self.agents['recon'] = recon
        
        await recon.run()
        
        # 2. Run ChainBuilder to look for initial paths
        await self.chain_builder.analyze_chains()
        
        logger.info(f"🏁 Mission Completed for {self.target}")

    async def on_recon_complete(self, ctx: HookContext):
        """Triggered when recon finishes. Handover to specialized agents."""
        logger.info(f"🔄 Handover: Recon complete for {ctx.target}. Checking for AD opportunities...")
        
        # Check if any Windows/SMB hosts were found in the global graph
        has_ad = False
        for node_id, data in self.global_graph.nodes.items():
            if "Active Directory" in str(data) or "domain:" in str(data):
                has_ad = True
                target_domain = node_id
                break
        
        if has_ad:
            logger.info(f"🏰 AD detected on {target_domain}. Dispatching ADPentestAgent.")
            from agents.ad_pentest_agent import ADPentestAgent
            ad_agent = ADPentestAgent(domain=target_domain, scope_manager=self.scope_manager)
            ad_agent.graph = self.global_graph
            self.agents['ad_pentest'] = ad_agent
            await ad_agent.run()

    def on_chain_detected(self, ctx: HookContext):
        """Triggered when a potential exploit chain is found."""
        logger.info(f"🔗 MissionController: Attack chain detected! {ctx.metadata}")
        # Could automatically dispatch exploit agents here
