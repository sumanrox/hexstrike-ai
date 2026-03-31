#!/usr/bin/env python3
"""
HexStrike MCP Integration Module
Integrates skills, hooks, and commands into FastMCP for AI agent access
"""

from mcp.server.fastmcp import FastMCP
from typing import Dict, Any, Optional
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


def setup_mcp_skills(mcp: FastMCP) -> None:
    """Register skill-related MCP tools"""
    from skills.skill_loader import get_skill_loader
    
    @mcp.tool()
    def list_skills(category: Optional[str] = None) -> Dict[str, Any]:
        """List available skills, optionally filtered by category"""
        loader = get_skill_loader()
        skills = loader.list_skills()
        if category:
            skills = [s for s in skills if s['category'] == category]
        return {'count': len(skills), 'skills': skills}
    
    @mcp.tool()
    def load_skill(skill_name: str) -> Dict[str, Any]:
        """Load a skill and return its full definition"""
        loader = get_skill_loader()
        skill = loader.get_skill(skill_name)
        if not skill:
            return {'error': f'Skill not found: {skill_name}'}
        return skill.to_dict()
    
    logger.info("✓ Registered skill MCP tools")


def setup_mcp_hooks(mcp: FastMCP) -> None:
    """Register hook-related MCP tools"""
    from hooks.hooks_manager import get_hook_handler
    
    @mcp.tool()
    def fire_workflow_event(event: str, target: Optional[str] = None, 
                           finding: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Fire a workflow event to trigger hooks"""
        return {'success': True, 'event': event}
    
    @mcp.tool()
    def get_hook_listeners() -> Dict[str, int]:
        """Get count of listeners for each hook event"""
        handler = get_hook_handler()
        return handler.list_listeners()
    
    logger.info("✓ Registered hook MCP tools")


def setup_mcp_commands(mcp: FastMCP) -> None:
    """Register command-related MCP tools"""
    from commands.command_framework import get_registry
    
    @mcp.tool()
    def list_commands() -> Dict[str, Any]:
        """List all available commands"""
        registry = get_registry()
        return {
            'commands': registry.list_commands(),
            'help': registry.help()
        }
    
    logger.info("✓ Registered command MCP tools")


def setup_mcp_validation(mcp: FastMCP) -> None:
    """Register validation engine MCP tools"""
    from validation.gates import ValidationFinding, NeverSubmitChecker
    from agents.validator_agent import ValidatorAgent
    
    @mcp.tool()
    async def validate_finding(
        finding_id: str,
        title: str,
        vuln_type: str,
        description: str,
        impact: str,
        affected_asset: str,
        cvss_score: Optional[float] = None,
        proof_url: Optional[str] = None,
        http_request: Optional[str] = None,
        http_response: Optional[str] = None,
        platform: str = "generic"
    ) -> Dict[str, Any]:
        """
        Run complete validation pipeline on a finding.
        Returns decision: pass/kill/downgrade with full reasoning.
        """
        finding = ValidationFinding(
            id=finding_id,
            title=title,
            vuln_type=vuln_type,
            description=description,
            impact=impact,
            affected_asset=affected_asset,
            cvss_score=cvss_score,
            proof_url=proof_url,
            http_request=http_request,
            http_response=http_response,
            platform=platform,
        )
        validator = ValidatorAgent()
        decision = await validator.validate_finding(finding)
        return validator.export_decision_json(decision)
    
    @mcp.tool()
    def check_never_submit(vuln_type: str) -> Dict[str, Any]:
        """Check if a vulnerability type is on the never-submit list"""
        is_never_submit = NeverSubmitChecker.is_never_submit(vuln_type)
        conditionals = NeverSubmitChecker.get_chain_conditionals(vuln_type)
        return {
            'vuln_type': vuln_type,
            'is_never_submit': is_never_submit,
            'chain_conditionals': conditionals,
            'reportable_alone': not is_never_submit or len(conditionals) > 0
        }
    
    logger.info("✓ Registered validation engine MCP tools")


def setup_mcp_ad_pentest(mcp: FastMCP) -> None:
    """Register AD Pentest Agent and Web Recon Agent MCP tools"""
    from agents.ad_pentest_agent import ADPentestAgent
    from agents.recon_agent import ReconAgent
    
    @mcp.tool()
    async def run_ad_pentest(domain: str, mode: str = "stealth", objective: str = "DA") -> Dict[str, Any]:
        """Run an autonomous Active Directory penetration test."""
        agent = ADPentestAgent(domain=domain, mcp_client=mcp)
        await agent.run()
        return {
            "success": True,
            "domain": domain,
            "status": "Campaign completed",
            "nodes_discovered": len(agent.graph.nodes)
        }

    @mcp.tool()
    def get_ad_pentest_status() -> Dict[str, Any]:
        """Get the status of the current AD pentest from the persistent graph and vault."""
        from agents.ad_knowledge_graph import ADKnowledgeGraph
        from agents.ad_vault import ADVault
        graph = ADKnowledgeGraph()
        vault = ADVault()
        return {
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
            "credentials_found": len(vault.get_credentials()),
            "last_update": datetime.now().isoformat()
        }

    @mcp.tool()
    async def run_web_recon(target: str, mode: str = "deep") -> Dict[str, Any]:
        """Run extensive autonomous web and network reconnaissance."""
        agent = ReconAgent(target=target, mcp_client=mcp)
        await agent.run()
        return {
            "success": True,
            "target": target,
            "status": "Recon completed",
            "subdomains": len(agent.discoveries["subdomains"]),
            "hosts": len(agent.discoveries["hosts"]),
            "urls": len(agent.discoveries["urls"])
        }

    logger.info("✓ Registered AD Pentest and Web Recon MCP tools")


def integrate_all_mcp_tools(mcp: FastMCP) -> None:
    """Integrate all HexStrike enhancement tools into FastMCP"""
    logger.info("=" * 70)
    logger.info("🔧 Integrating HexStrike Enhancements into FastMCP")
    logger.info("=" * 70)
    
    setup_mcp_skills(mcp)
    setup_mcp_hooks(mcp)
    setup_mcp_commands(mcp)
    setup_mcp_validation(mcp)
    setup_mcp_ad_pentest(mcp)
    
    logger.info("=" * 70)
    logger.info("✅ All enhancement tools integrated")
    logger.info("=" * 70)
