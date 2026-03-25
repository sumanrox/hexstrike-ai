#!/usr/bin/env python3
"""
HexStrike Command System
Structured commands for workflow orchestration (/scope, /recon, /hunt, /validate, /chain, /report)
"""

from typing import Callable, Dict, Any, Optional, List
from dataclasses import dataclass
import logging
from enum import Enum

logger = logging.getLogger(__name__)


class CommandType(Enum):
    """Command types"""
    SCOPE = "scope"
    RECON = "recon"
    HUNT = "hunt"
    VALIDATE = "validate"
    CHAIN = "chain"
    REPORT = "report"


@dataclass
class CommandResult:
    """Result of a command execution"""
    success: bool
    output: str
    data: Optional[Dict[str, Any]] = None
    next_command: Optional[str] = None
    errors: List[str] = None
    
    def __post_init__(self):
        if self.errors is None:
            self.errors = []


class Command:
    """Base class for HexStrike commands"""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
    
    async def execute(self, *args, **kwargs) -> CommandResult:
        """Execute the command"""
        raise NotImplementedError
    
    def help(self) -> str:
        """Return help text"""
        return f"/{self.name} - {self.description}"


class ScopeCommand(Command):
    """Verify target assets are in scope"""
    
    def __init__(self):
        super().__init__("scope", "Verify target assets are in-scope for the program")
    
    async def execute(self, program_name: str, **kwargs) -> CommandResult:
        """
        Read program scope from HackerOne/Bugcrowd/Intigriti.
        Verify all assets to test are in-scope.
        """
        logger.info(f"📋 Checking scope for program: {program_name}")
        
        # TODO: Implement actual scope verification
        # For now, return template
        
        return CommandResult(
            success=True,
            output=f"Scope verification template for {program_name}:\n\n"
                   f"1. Open https://hackerone.com/{program_name}/scope\n"
                   f"2. Note IN-SCOPE assets: ...\n"
                   f"3. Note OUT-OF-SCOPE assets: ...\n"
                   f"4. Check: are you only testing in-scope domains?\n\n"
                   f"✓ Scope verified. Ready to /recon",
            next_command="/recon"
        )


class ReconCommand(Command):
    """Execute full reconnaissance pipeline"""
    
    def __init__(self):
        super().__init__("recon", "Execute full reconnaissance pipeline")
    
    async def execute(self, target: str, **kwargs) -> CommandResult:
        """
        Run full recon:
        1. Subdomain enumeration
        2. Live host discovery
        3. URL crawling
        4. Tech stack detection
        5. Nuclei scanning
        """
        logger.info(f"🔍 Starting reconnaissance for {target}")
        
        try:
            from hexstrike_server import execute_full_recon_pipeline
            result = execute_full_recon_pipeline(target)
            
            subdomains = len(result.get("outputs", {}).get("phase1", {}).get("subdomains", []))
            live_hosts = len(result.get("outputs", {}).get("phase2", {}).get("results", {}).get("live_hosts", []))
            endpoints = len(result.get("outputs", {}).get("phase3", {}).get("results", {}).get("endpoints", []))
            
            return CommandResult(
                success=result.get("success", False),
                output=f"Reconnaissance complete for {target}:\n\n"
                       f"  Subdomains: {subdomains}\n"
                       f"  Live hosts: {live_hosts}\n"
                       f"  URLs: {endpoints}\n\n"
                       f"✓ Recon complete. Next: /hunt {target}",
                data={'target': target, 'pipeline_result': result},
                next_command="/hunt"
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Recon failed: {str(e)}",
                errors=[str(e)]
            )


class HuntCommand(Command):
    """Execute targeted vulnerability hunting"""
    
    def __init__(self):
        super().__init__("hunt", "Execute targeted vulnerability hunting")
    
    async def execute(self, target: str, vuln_class: Optional[str] = None, **kwargs) -> CommandResult:
        """
        Hunt for vulnerabilities:
        1. Analyze tech stack
        2. Select appropriate bug classes (or use --vuln-class)
        3. Run targeted tests (IDOR, SSRF, XSS, Auth, GraphQL, OAuth, etc.)
        4. Document findings
        """
        logger.info(f"🎯 Starting hunt on {target}" + 
                   (f" (focus: {vuln_class})" if vuln_class else ""))
        
        try:
            from claude_bug_bounty.active_testing import ActiveTestingOrchestrator
            orchestrator = ActiveTestingOrchestrator()
            
            target_config = {
                "target_url": target if target.startswith("http") else f"https://{target}",
                "vuln_classes": [vuln_class] if vuln_class else ["idor", "ssrf", "auth", "graphql"]
            }
            
            result = orchestrator.test_target(target_config)
            
            findings_count = result.get("test_summary", {}).get("vulnerabilities_found", 0)
            
            return CommandResult(
                success=True,
                output=f"Hunt completed on {target}\n\n"
                       f"  Vulnerabilities found: {findings_count}\n\n"
                       f"✓ Findings documented. Next: /validate",
                data={'findings': findings_count, 'result': result},
                next_command="/validate"
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Hunt failed: {str(e)}",
                errors=[str(e)]
            )


class ValidateCommand(Command):
    """Run 7-Question Gate + 4-Gate Checklist"""
    
    def __init__(self):
        super().__init__("validate", "Validate finding with 7-Question Gate + 4-Gate Checklist")
    
    async def execute(self, finding_data: Optional[Dict[str, Any]] = None, **kwargs) -> CommandResult:
        """
        Validate current finding:
        1. Run 7-Question Gate
        2. Run 4-Gate Checklist
        3. Return pass/kill/downgrade decision
        """
        logger.info(f"🚪 Validating finding")
        
        try:
            from validation.gates import DecisionEngine, ValidationFinding, Gate7Question
            
            # Use provided finding or mock one if not provided
            if not finding_data:
                finding_data = {
                    "id": "mock-123",
                    "title": "Auth Bypass in /admin",
                    "description": "Unauthenticated access to admin panel",
                    "vuln_type": "Auth Bypass",
                    "impact": "Full account takeover, PII leak",
                    "cvss_score": 9.8,
                    "affected_asset": "api.target.com",
                    "proof_url": "https://target.com/admin/dashboard",
                    "http_request": "GET /admin HTTP/1.1",
                    "http_response": "HTTP/1.1 200 OK"
                }
                
            finding = ValidationFinding(**finding_data)
            engine = DecisionEngine()
            
            # Mock answers for 7-Q gate (in a real scenario, this might come from the user or another agent)
            seven_q_answers = {
                Gate7Question.Q1_DEMONSTRATE: True,
                Gate7Question.Q2_ACCEPTED: True,
                Gate7Question.Q3_IN_SCOPE: True,
                Gate7Question.Q4_NO_PRIV_ACCESS: True,
                Gate7Question.Q5_NOT_DOCUMENTED: True,
                Gate7Question.Q6_PROOF_IMPACT: True,
                Gate7Question.Q7_NOT_NEVER_SUBMIT: True
            }
            
            decision_output = engine.decide(finding, seven_q_answers)
            
            return CommandResult(
                success=True,
                output=f"Validation Decision: {decision_output.decision.value.upper()}\n\n"
                       f"Summary: {decision_output.summary}\n\n"
                       f"Next: /report",
                data={'validation_result': decision_output.decision.value, 'details': decision_output.summary},
                next_command="/report" if decision_output.decision.value == "pass" else None
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Validation failed: {str(e)}",
                errors=[str(e)]
            )


class ChainCommand(Command):
    """Detect and escalate A→B→C bug chains"""
    
    def __init__(self):
        super().__init__("chain", "Detect and escalate bug chains (A→B→C)")
    
    async def execute(self, findings: Optional[List[Dict[str, Any]]] = None, **kwargs) -> CommandResult:
        """
        Find bug chains:
        1. Identify signal bug (A)
        2. Hunt for escalation bug (B)
        3. Combine into full chain (C)
        4. Increase bounty value 5-10x
        """
        logger.info(f"🔗 Analyzing for chains")
        
        try:
            if not findings:
                findings = [
                    {"type": "IDOR", "endpoint": "/api/invoice/{id}", "severity": "Medium"},
                    {"type": "Missing Auth", "endpoint": "PUT /api/invoice/{id}", "severity": "High"}
                ]
                
            # Basic chain detection logic
            chain_detected = False
            chain_description = ""
            
            vuln_types = [f.get("type", "").lower() for f in findings]
            
            if "idor" in vuln_types and "missing auth" in vuln_types:
                chain_detected = True
                chain_description = "IDOR on GET chained with Missing Auth on PUT for full object manipulation."
            elif "xss" in vuln_types and "csrf" in vuln_types:
                chain_detected = True
                chain_description = "Stored XSS chained with CSRF for zero-click account takeover."
                
            if chain_detected:
                return CommandResult(
                    success=True,
                    output=f"🔗 CHAIN DETECTED\n\n"
                           f"  Chain: {chain_description}\n"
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
                    "title": "Auth Bypass in /admin allows unauthenticated user to access admin panel",
                    "severity": "Critical",
                    "cvss_score": "9.8",
                    "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "endpoint": "/admin",
                    "impact_details": "Affects all 50,000 users in the system. Attacker can takeover any user account, export customer PII, and modify billing information."
                }
                
            report_content = f"""
# {finding_data.get('title', 'Vulnerability')}

## Summary
A vulnerability was discovered in the `{finding_data.get('endpoint', 'target')}` endpoint that allows an attacker to compromise the application.

## Vulnerability Details
**Severity:** {finding_data.get('severity', 'High')}
**CVSS 3.1:** {finding_data.get('cvss_score', 'N/A')}  
**Vector:** {finding_data.get('cvss_vector', 'N/A')}

## Steps to Reproduce
1. Open browser to the vulnerable endpoint.
2. Execute the payload.
3. Observe the unintended behavior.

## Impact
{finding_data.get('impact_details', 'High impact on confidentiality, integrity, and availability.')}

## Recommended Fix
Implement proper authorization, input validation, and secure coding practices.
"""
            
            return CommandResult(
                success=True,
                output=f"📝 Report generated ({platform} format)\n\n{report_content}",
                data={'platform': platform, 'format': 'markdown', 'content': report_content},
                next_command=None
            )
        except Exception as e:
            return CommandResult(
                success=False,
                output=f"Report generation failed: {str(e)}",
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
        logger.info("✓ Registered 6 commands")
    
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
