"""
Specialized ValidatorAgent for comprehensive finding validation.

Orchestrates the full validation pipeline:
1. Load validation skill and context
2. Run 7-Question Gate
3. Run 4-Gate Checklist
4. Generate validation decision
5. Output pass/kill/downgrade with detailed reasoning

The agent can be called directly or via MCP by Claude/Copilot/Gemini-cli.
"""

import logging
import asyncio
from typing import Optional, List, Dict, Any

from validation.gates import (
    ValidationFinding,
    NeverSubmitChecker,
    DecisionEngine,
    Gate7Question,
    ValidationDecision,
    ValidationDecisionOutput,
)
from skills.skill_loader import get_skill_loader

logger = logging.getLogger(__name__)


class ValidatorAgent:
    """
    Specialized agent for finding validation.
    
    Responsibilities:
    - Load validation skill and decision gates
    - Conduct interactive 7-Question assessment
    - Run automated 4-Gate checklist
    - Generate pass/kill/downgrade decisions
    - Produce detailed validation reports
    """
    
    def __init__(self):
        """Initialize validator agent."""
        self.skill_loader = get_skill_loader()
        self.validation_skill = None
        self.decision_engine = DecisionEngine()
        self.validation_decisions: Dict[str, ValidationDecisionOutput] = {}
        
        logger.info("ValidatorAgent initialized")
    
    async def load_validation_skill(self) -> bool:
        """
        Load the triage-validation skill which contains gate definitions.
        
        Returns:
            True if skill loaded successfully
        """
        try:
            self.validation_skill = self.skill_loader.load_skill("triage-validation")
            if not self.validation_skill:
                logger.error("Failed to load triage-validation skill")
                return False
            
            logger.info("Validation skill loaded successfully")
            logger.info(f"Skill workflow: {self.validation_skill.workflow_steps}")
            return True
        except Exception as e:
            logger.error(f"Error loading validation skill: {e}", exc_info=True)
            return False
    
    async def run_seven_question_gate(
        self,
        finding: ValidationFinding,
        interactive: bool = False
    ) -> Dict[Gate7Question, bool]:
        """
        Run 7-Question Gate assessment.
        
        Args:
            finding: Finding to assess
            interactive: If True, return placeholders; False, use mock assessment
            
        Returns:
            Dictionary of answers
        """
        logger.info(f"Running 7-Question Gate for: {finding.id}")
        
        # In production, this would prompt the user interactively
        # For now, use mock answers based on finding characteristics
        
        answers = {
            Gate7Question.Q1_DEMONSTRATE: True if finding.proof_url else False,
            Gate7Question.Q2_ACCEPTED: True,  # Assume accepted unless marked otherwise
            Gate7Question.Q3_IN_SCOPE: True if finding.affected_asset else False,
            Gate7Question.Q4_NO_PRIV_ACCESS: True,  # Assume no priv needed unless noted
            Gate7Question.Q5_NOT_DOCUMENTED: True,  # Assume not documented
            Gate7Question.Q6_PROOF_IMPACT: bool(finding.http_response),
            Gate7Question.Q7_NOT_NEVER_SUBMIT: not NeverSubmitChecker.is_never_submit(finding.vuln_type),
        }
        
        logger.info(f"7-Question answers: {[f'{q.value}={v}' for q, v in answers.items()]}")
        return answers
    
    async def validate_finding(
        self,
        finding: ValidationFinding,
        disclosed_reports: Optional[List[str]] = None,
    ) -> ValidationDecisionOutput:
        """
        Run complete validation pipeline on a finding.
        
        Args:
            finding: Finding to validate
            disclosed_reports: List of disclosed report titles for dedup
            
        Returns:
            ValidationDecisionOutput with decision and reasoning
        """
        logger.info(f"=== VALIDATING FINDING: {finding.id} ===")
        logger.info(f"Type: {finding.vuln_type}, Asset: {finding.affected_asset}")
        
        # Load skill if not already loaded
        if not self.validation_skill:
            await self.load_validation_skill()
        
        # Step 1: Run 7-Question Gate
        logger.info("\n[Step 1] Running 7-Question Gate...")
        q7_answers = await self.run_seven_question_gate(finding, interactive=False)
        
        # Check for never-submit conditions
        chain_conditionals = None
        if NeverSubmitChecker.is_never_submit(finding.vuln_type):
            logger.info(f"Finding type '{finding.vuln_type}' is on never-submit list")
            if finding.researcher_notes:
                chain_conditionals = finding.researcher_notes.split(";")
        
        # Step 2: Make decision
        logger.info("\n[Step 2] Running decision engine...")
        decision = self.decision_engine.decide(
            finding,
            q7_answers,
            chain_conditionals=chain_conditionals,
            disclosed_reports=disclosed_reports,
        )
        
        # Store decision
        self.validation_decisions[finding.id] = decision
        
        # Step 3: Log decision
        logger.info(f"\n[DECISION] {decision.decision.value.upper()}")
        logger.info(f"[SCORE] {decision.score:.1f}%")
        if decision.summary:
            logger.info(f"[REASON] {decision.summary}")
        
        return decision
    
    async def batch_validate(
        self,
        findings: List[ValidationFinding],
        disclosed_reports: Optional[List[str]] = None,
    ) -> Dict[str, ValidationDecisionOutput]:
        """
        Validate multiple findings concurrently.
        
        Args:
            findings: List of findings to validate
            disclosed_reports: List of disclosed reports for dedup
            
        Returns:
            Dictionary mapping finding ID to decision
        """
        logger.info(f"Starting batch validation of {len(findings)} findings")
        
        # Create validation tasks
        tasks = [
            self.validate_finding(finding, disclosed_reports)
            for finding in findings
        ]
        
        # Run concurrently
        results = await asyncio.gather(*tasks)
        
        # Map back to finding IDs
        decisions = {result.finding_id: result for result in results}
        
        # Summary
        logger.info("\n=== BATCH VALIDATION SUMMARY ===")
        pass_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.PASS)
        kill_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.KILL)
        down_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.DOWNGRADE)
        
        logger.info(f"PASS: {pass_count}, KILL: {kill_count}, DOWNGRADE: {down_count}")
        
        return decisions
    
    def get_decision(self, finding_id: str) -> Optional[ValidationDecisionOutput]:
        """Get a stored validation decision."""
        return self.validation_decisions.get(finding_id)
    
    def export_decision_json(self, decision: ValidationDecisionOutput) -> Dict[str, Any]:
        """
        Export validation decision as JSON-serializable dict.
        
        Returns:
            Dictionary safe for JSON serialization
        """
        return {
            "finding_id": decision.finding_id,
            "decision": decision.decision.value,
            "score": decision.score,
            "summary": decision.summary,
            "reasoning": decision.reasoning,
            "recommendations": decision.recommendations,
            "downgrade": {
                "from": decision.downgrade_from,
                "to": decision.downgrade_to,
                "reason": decision.downgrade_reason,
            } if decision.downgrade_reason else None,
            "timestamp": decision.timestamp.isoformat(),
            "seven_question_detail": {
                "decision": decision.seven_question_result.decision.value if decision.seven_question_result else None,
                "failed_question": decision.seven_question_result.failed_question.value if decision.seven_question_result and decision.seven_question_result.failed_question else None,
                "failed_reason": decision.seven_question_result.failed_reason if decision.seven_question_result else None,
            } if decision.seven_question_result else None,
            "four_gate_detail": {
                "overall_score": decision.four_gate_result.overall_quality_score if decision.four_gate_result else None,
                "passed": decision.four_gate_result.passed_count if decision.four_gate_result else None,
                "gates": {
                    name: {
                        "passed": gate.passed,
                        "score": gate.score,
                        "recommendation": gate.recommendation,
                    }
                    for name, gate in (decision.four_gate_result.gates.items() if decision.four_gate_result else [])
                } if decision.four_gate_result else None,
            } if decision.four_gate_result else None,
        }


async def main():
    """Example usage of ValidatorAgent."""
    # Create test finding
    finding = ValidationFinding(
        id="test-001",
        title="IDOR in user profile endpoint",
        description="User IDs are sequential and can be enumerated to access other users' profiles",
        vuln_type="IDOR",
        impact="Attackers can read any user's profile data including email and phone number",
        cvss_score=6.5,
        affected_asset="api.example.com",
        proof_url="https://api.example.com/user/123",
        http_request="GET /user/456 HTTP/1.1\nHost: api.example.com",
        http_response="200 OK\n{\"id\": 456, \"email\": \"victim@example.com\", \"phone\": \"555-1234\"}",
        platform="HackerOne",
    )
    
    # Create and run validator
    validator = ValidatorAgent()
    decision = await validator.validate_finding(finding)
    
    # Export result
    import json
    result_json = validator.export_decision_json(decision)
    print("\n" + "="*80)
    print("VALIDATION RESULT")
    print("="*80)
    print(json.dumps(result_json, indent=2))


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    asyncio.run(main())
