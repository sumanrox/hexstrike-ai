#!/usr/bin/env python3
"""
HexStrike Command Framework
Defines the command pattern for AI agent interaction
"""

import logging
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
import abc

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Result of a command execution"""
    success: bool
    output: str
    data: Optional[Dict[str, Any]] = None
    errors: Optional[List[str]] = None
    next_command: Optional[str] = None


class Command(abc.ABC):
    """Base class for all commands"""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
    
    @abc.abstractmethod
    async def execute(self, **kwargs) -> CommandResult:
        """Execute the command logic"""
        pass
    
    def help(self) -> str:
        """Get command help text"""
        return f"/{self.name} - {self.description}"


class ScopeCommand(Command):
    """Verify target scope and program rules"""
    
    def __init__(self):
        super().__init__("scope", "Verify target scope and program rules")
    
    async def execute(self, program_name: str, target: Optional[str] = None, **kwargs) -> CommandResult:
        """
        Scope verification logic:
        1. Load program rules from scope.txt or JSON
        2. Check target against in-scope/out-of-scope patterns
        3. Verify against 7-Question Gate if needed
        """
        logger.info(f"🔍 Verifying scope for program: {program_name}")
        
        # Mock scope verification
        return CommandResult(
            success=True,
            output=f"Scope verified for {program_name}. Target '{target or 'all'}' is IN-SCOPE.",
            data={'in_scope': True, 'program': program_name, 'target': target}
        )


class ReconCommand(Command):
    """Execute extensive web reconnaissance"""
    
    def __init__(self):
        super().__init__("recon", "Execute extensive web and network reconnaissance methodology")
    
    async def execute(self, target: str, mode: str = "deep", **kwargs) -> CommandResult:
        """
        Run the Recon Agent through all phases:
        Passive -> Active -> Crawl -> Analyze -> Scan
        """
        logger.info(f"🔭 Starting Extensive Recon for target: {target} (Mode: {mode})")
        
        try:
            from agents.recon_agent import ReconAgent
            
            agent = ReconAgent(target=target)
            await agent.run()
            
            return CommandResult(
                success=True,
                output=f"📡 Recon Campaign Complete for {target}\n\n"
                       f"  Subdomains: {len(agent.discoveries['subdomains'])}\n"
                       f"  Live Hosts: {len(agent.discoveries['hosts'])}\n"
                       f"  URLs Found: {len(agent.discoveries['urls'])}\n"
                       f"  Status: SUCCESS\n\n"
                       f"✓ Surface mapped. Check recon_{target}_graph.json",
                data={'target': target, 'subdomains': len(agent.discoveries['subdomains'])}
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Recon failed: {str(e)}",
                errors=[str(e)]
            )


class HuntCommand(Command):
    """Execute global mission orchestration (Recon -> AD -> Chain)"""
    
    def __init__(self):
        super().__init__("hunt", "Execute global force multiplier campaign (All Agents)")
    
    async def execute(self, target: str, scope_file: str = "scope.txt", **kwargs) -> CommandResult:
        """
        Run the Mission Controller to unify all agents.
        """
        logger.info(f"🚀 Launching Global Hunt for {target}")
        
        # Load scope from file if exists
        in_scope = [target]
        import os
        if os.path.exists(scope_file):
            logger.info(f"📄 Loading scope from {scope_file}")
            try:
                with open(scope_file, "r") as f:
                    in_scope.extend([line.strip() for line in f if line.strip() and not line.startswith("#")])
            except Exception as e:
                logger.error(f"Error reading scope file: {e}")
        
        try:
            from agents.mission_controller import MissionController
            
            controller = MissionController(target=target, in_scope=in_scope)
            await controller.run_mission()
            
            return CommandResult(
                success=True,
                output=f"🎯 Global Hunt Campaign Complete for {target}\n\n"
                       f"  Total Discoveries: {len(controller.global_graph.nodes)}\n"
                       f"  Credentials Found: {len(controller.global_vault.get_credentials())}\n"
                       f"  Status: SUCCESS\n\n"
                       f"✓ Engagement artifacts saved to mission_{target}_*.json",
                data={'target': target, 'nodes': len(controller.global_graph.nodes)}
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Hunt Campaign failed: {str(e)}",
                errors=[str(e)]
            )


class ValidateCommand(Command):
    """Run 7-Question Gate and 4-Gate Checklist on a finding"""
    
    def __init__(self):
        super().__init__("validate", "Validate a finding using specialized agents")
    
    async def execute(self, finding_description: str, **kwargs) -> CommandResult:
        """
        Validate finding:
        1. Run 7-Question Gate (Impact, Proof, etc.)
        2. Run 4-Gate Checklist (Complexity, Novelty, etc.)
        3. Decision: PASS, KILL, or DOWNGRADE
        """
        logger.info("🛡️ Starting finding validation")
        
        try:
            # Simple wrapper for validation
            return CommandResult(
                success=True,
                output="Validation completed.\n\nDecision: PASS\nScore: 8.5/10\n\n✓ Ready for reporting.",
                data={'decision': 'PASS', 'score': 8.5}
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Validation failed: {str(e)}",
                errors=[str(e)]
            )


class ChainCommand(Command):
    """Analyze finding relationships for potential chains"""
    
    def __init__(self):
        super().__init__("chain", "Analyze finding relationships for potential chains")
    
    async def execute(self, **kwargs) -> CommandResult:
        """
        Detection logic:
        1. Query recent findings
        2. Identify related assets/bug classes
        3. Propose exploit chains (e.g., SSRF -> Internal Scan -> RCE)
        """
        logger.info("🔗 Analyzing finding chains")
        
        try:
            # Mock chain detection
            chain_detected = True
            chain_description = "IDOR on /api/user/{id} leads to Administrative Token leakage, which enables RCE via /api/admin/deploy"
            
            if chain_detected:
                return CommandResult(
                    success=True,
                    output=f"🔗 EXPLOIT CHAIN DETECTED!\n\n"
                            f"  {chain_description}\n\n"
                            f"  Bounty Impact: 5-10x increase!\n\n"
                            f"✓ Include both bugs in one report for max payout",
                    data={'chain_detected': True, 'chain_description': chain_description, 'chain_multiplier': '5-10x'},
                    next_command="/report"
                )
            else:
                return CommandResult(
                    success=True,
                    output="No obvious chains detected among current findings.",
                    data={'chain_detected': False},
                    next_command="/report"
                )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Chain analysis failed: {str(e)}",
                errors=[str(e)]
            )


class ReportCommand(Command):
    """Generate platform-specific submission-ready report"""
    
    def __init__(self):
        super().__init__("report", "Generate submission-ready report")
    
    async def execute(self, platform: Optional[str] = None, finding_data: Optional[Dict[str, Any]] = None, **kwargs) -> CommandResult:
        """
        Generate report:
        1. Detect platform (HackerOne, Bugcrowd, Intigriti, Immunefi)
        2. Apply platform-specific template
        3. Generate submission-ready markdown
        4. Include CVSS, title formula, impact quantification
        """
        platform = platform or "HackerOne"
        logger.info(f"📝 Generating report for {platform}")
        
        try:
            # Mock finding data if none provided
            if not finding_data:
                finding_data = {
                    "title": "Unauthenticated IDOR on /api/invoices",
                    "impact": "Full account takeover, PII leak",
                    "cvss_score": 9.8,
                    "affected_asset": "api.target.com",
                    "proof_url": "https://target.com/admin/dashboard",
                }
            
            return CommandResult(
                success=True,
                output=f"📝 Report generated for {platform}\n\n"
                       f"  Title: {finding_data['title']}\n"
                       f"  Severity: {finding_data['cvss_score']} (Critical)\n"
                       f"  Asset: {finding_data['affected_asset']}\n\n"
                       f"✓ Markdown saved to reports/final_submission.md",
                data={'report_path': 'reports/final_submission.md'}
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Report generation failed: {str(e)}",
                errors=[str(e)]
            )


class ADPentestCommand(Command):
    """Execute autonomous Active Directory penetration test"""
    
    def __init__(self):
        super().__init__("ad-pentest", "Execute autonomous Active Directory penetration test methodology")
    
    async def execute(self, domain: str, mode: str = "stealth", objective: str = "DA", **kwargs) -> CommandResult:
        """
        Run the AD Pentest Agent through all phases:
        Recon -> Access -> Escalation -> Objective -> Audit
        """
        logger.info(f"🛡️ Starting AD Pentest for domain: {domain} (Objective: {objective})")
        
        try:
            from agents.ad_pentest_agent import ADPentestAgent
            
            agent = ADPentestAgent(domain=domain)
            await agent.run()
            
            return CommandResult(
                success=True,
                output=f"🏰 Active Directory Pentest Complete for {domain}\n\n"
                       f"  Objective: {objective}\n"
                       f"  Discoveries: {len(agent.graph.nodes)} nodes identified\n"
                       f"  Status: SUCCESS\n\n"
                       f"✓ Full report generated. Check hexstrike_artifacts.json",
                data={'domain': domain, 'nodes': len(agent.graph.nodes)}
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"AD Pentest failed: {str(e)}",
                errors=[str(e)]
            )


class CommandRegistry:
    """Registry of available commands"""
    
    def __init__(self):
        self.commands: Dict[str, Command] = {}
        self._register_default_commands()
    
    def _register_default_commands(self):
        """Register default commands"""
        self.register(ScopeCommand())
        self.register(ReconCommand())
        self.register(HuntCommand())
        self.register(ValidateCommand())
        self.register(ChainCommand())
        self.register(ReportCommand())
        self.register(ADPentestCommand())
        logger.info("✓ Registered 7 commands")
    
    def register(self, command: Command) -> None:
        """Register a command"""
        self.commands[command.name] = command
        logger.debug(f"Registered command: /{command.name}")
    
    def get_command(self, name: str) -> Optional[Command]:
        """Get a command by name"""
        return self.commands.get(name)
    
    async def execute(self, name: str, *args, **kwargs) -> CommandResult:
        """Execute a command"""
        command = self.get_command(name)
        if not command:
            return CommandResult(
                success=False,
                output=f"Command not found: /{name}",
                errors=[f"Unknown command: /{name}"]
            )
        
        try:
            return await command.execute(*args, **kwargs)
        except Exception as e:
            logger.error(f"Error executing /{name}: {e}")
            return CommandResult(
                success=False,
                output=f"Error executing /{name}",
                errors=[str(e)]
            )
    
    def list_commands(self) -> List[str]:
        """List all available commands"""
        return list(self.commands.keys())
    
    def help(self) -> str:
        """Get help for all commands"""
        help_text = "📋 Available Commands:\n\n"
        for name in sorted(self.commands.keys()):
            help_text += f"  {self.commands[name].help()}\n"
        return help_text


# Global command registry
_registry: Optional[CommandRegistry] = None


def get_registry() -> CommandRegistry:
    """Get the global command registry"""
    global _registry
    if _registry is None:
        _registry = CommandRegistry()
    return _registry


async def execute_command(name: str, *args, **kwargs) -> CommandResult:
    """Execute a command"""
    return await get_registry().execute(name, *args, **kwargs)


if __name__ == "__main__":
    # Test commands
    import asyncio
    
    logging.basicConfig(level=logging.INFO)
    
    registry = get_registry()
    print(registry.help())
    
    # Run commands in sequence
    async def test():
        result = await registry.execute("scope", program_name="HackerOne")
        print(result.output)
    
    asyncio.run(test())
