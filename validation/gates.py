"""
7-Question Gate and 4-Gate Checklist validation framework.

This module implements the core validation logic that determines whether
a finding should be reported, killed, or downgraded before submission.

The validation flow:
1. 7-Question Gate: Binary decision tree (ONE wrong answer = KILL)
2. 4-Gate Checklist: Sequential validation (confirmed/impact/dedup/quality)
3. Decision Output: Pass/Kill/Downgrade with detailed reasoning
"""

import logging
from enum import Enum
from typing import Optional, List, Dict, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)


class Gate7Question(str, Enum):
    """7-Question Gate questions (binary yes/no)."""
    Q1_DEMONSTRATE = "q1_demonstrate"
    Q2_ACCEPTED = "q2_accepted"
    Q3_IN_SCOPE = "q3_in_scope"
    Q4_NO_PRIV_ACCESS = "q4_no_priv_access"
    Q5_NOT_DOCUMENTED = "q5_not_documented"
    Q6_PROOF_IMPACT = "q6_proof_impact"
    Q7_NOT_NEVER_SUBMIT = "q7_not_never_submit"


class ValidationDecision(str, Enum):
    """Final validation decision."""
    PASS = "pass"
    KILL = "kill"
    DOWNGRADE = "downgrade"


@dataclass
class SevenQuestionResult:
    """Result of 7-Question Gate evaluation."""
    decision: ValidationDecision = ValidationDecision.PASS
    questions: Dict[Gate7Question, bool] = field(default_factory=dict)
    failed_question: Optional[Gate7Question] = None
    failed_reason: str = ""
    
    def is_passed(self) -> bool:
        """Check if all questions passed."""
        return all(self.questions.values())


@dataclass
class FourGateCheckpoint:
    """Result of individual 4-Gate checkpoint."""
    gate_name: str  # "confirmed", "impact", "dedup", "quality"
    passed: bool
    score: float  # 0.0-1.0
    details: Dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""


@dataclass
class FourGateResult:
    """Result of all 4 gates."""
    gates: Dict[str, FourGateCheckpoint] = field(default_factory=dict)
    overall_quality_score: float = 0.0
    passed_count: int = 0
    
    def is_all_passed(self) -> bool:
        """Check if all gates passed."""
        return all(g.passed for g in self.gates.values())
    
    def get_failed_gates(self) -> List[str]:
        """Get list of failed gate names."""
        return [name for name, gate in self.gates.items() if not gate.passed]


@dataclass
class ValidationFinding:
    """A finding being validated."""
    id: str
    title: str
    description: str
    vuln_type: str  # e.g., "Self-XSS", "SSRF", "IDOR"
    impact: str
    cvss_score: Optional[float] = None
    affected_asset: Optional[str] = None
    proof_url: Optional[str] = None
    http_request: Optional[str] = None
    http_response: Optional[str] = None
    platform: str = "generic"  # HackerOne, Bugcrowd, etc.
    
    # Metadata
    created_at: datetime = field(default_factory=datetime.utcnow)
    researcher_notes: str = ""


@dataclass
class ValidationDecisionOutput:
    """Final validation decision with reasoning."""
    finding_id: str
    decision: ValidationDecision
    score: float = 0.0  # 0.0-100.0 confidence
    
    # Decision reasons
    seven_question_result: Optional[SevenQuestionResult] = None
    four_gate_result: Optional[FourGateResult] = None
    
    # Detailed explanation
    summary: str = ""
    reasoning: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    
    # Downgrade reason (if applicable)
    downgrade_from: Optional[str] = None
    downgrade_to: Optional[str] = None
    downgrade_reason: str = ""
    
    timestamp: datetime = field(default_factory=datetime.utcnow)


class SevenQuestionValidator:
    """
    Binary decision gate: One wrong answer = KILL.
    
    This gate ensures findings meet minimum validity criteria before
    even attempting further validation.
    """
    
    QUESTIONS = {
        Gate7Question.Q1_DEMONSTRATE: {
            "text": "Can I demonstrate this vulnerability RIGHT NOW?",
            "explanation": "If you can't reproduce it, it's probably a false positive or race condition.",
            "consequence_no": "Can't be verified. KILL.",
        },
        Gate7Question.Q2_ACCEPTED: {
            "text": "Is the impact EXPLICITLY ACCEPTED by this program?",
            "explanation": "Some programs don't care about certain vulns (e.g., branding issues, privacy).",
            "consequence_no": "Out of scope for this program. KILL.",
        },
        Gate7Question.Q3_IN_SCOPE: {
            "text": "Is the affected asset DEFINITIVELY IN SCOPE?",
            "explanation": "Must be in the scope list. Subdomains must be explicitly listed or *.domain format.",
            "consequence_no": "Out of scope. KILL.",
        },
        Gate7Question.Q4_NO_PRIV_ACCESS: {
            "text": "Does the attack require PRIVILEGED ACCESS an attacker realistically can't get?",
            "explanation": "If you need admin creds or special network access, it's not actionable.",
            "consequence_no": "Requires privileged access. KILL.",
        },
        Gate7Question.Q5_NOT_DOCUMENTED: {
            "text": "Is this NOT known/documented behavior of the platform?",
            "explanation": "Some behavior is by-design. Known security misconfigs get lower payouts.",
            "consequence_no": "Already documented/known issue. KILL or DOWNGRADE.",
        },
        Gate7Question.Q6_PROOF_IMPACT: {
            "text": "Do you have PROOF OF IMPACT beyond 'technically possible'?",
            "explanation": "Must show real data exfil, account takeover, etc. Not just 'could theoretically'.",
            "consequence_no": "Only theoretical impact. KILL.",
        },
        Gate7Question.Q7_NOT_NEVER_SUBMIT: {
            "text": "Is this NOT on the never-submit list (or chain-valid)?",
            "explanation": "Some vulns are never reportable (self-XSS), unless part of a chain.",
            "consequence_no": "On never-submit list. KILL.",
        },
    }
    
    def __init__(self, never_submit_list: Optional[Dict[str, Dict[str, Any]]] = None):
        """
        Initialize validator.
        
        Args:
            never_submit_list: Dict mapping vuln type to conditionals
                Example: {
                    "Self-XSS": {"chain_conditionals": ["Stored XSS affects others"]},
                    "SSRF DNS-only": {"chain_conditionals": ["Internal service access"]}
                }
        """
        self.never_submit_list = never_submit_list or {}
    
    def evaluate(
        self,
        finding: ValidationFinding,
        answers: Dict[Gate7Question, bool],
        chain_conditionals: Optional[List[str]] = None
    ) -> SevenQuestionResult:
        """
        Evaluate all 7 questions.
        
        Args:
            finding: Finding to validate
            answers: Dict of {question: yes/no answer}
            chain_conditionals: If Q7 fails, check if finding has valid chain
            
        Returns:
            SevenQuestionResult with decision and details
        """
        logger.info(f"Starting 7-Question Gate for finding: {finding.id}")
        
        result = SevenQuestionResult(questions=answers)
        
        # Check each question in order
        for question in Gate7Question:
            if question not in answers:
                logger.warning(f"Missing answer for {question}")
                result.questions[question] = False
                continue
            
            answer = answers[question]
            result.questions[question] = answer
            
            # If ANY question fails (answer is False), KILL
            if not answer:
                logger.info(f"Question {question} failed: {self.QUESTIONS[question]['consequence_no']}")
                
                # Special case: Q7 might be killable if chain is valid
                if question == Gate7Question.Q7_NOT_NEVER_SUBMIT:
                    if chain_conditionals:
                        logger.info(f"Finding is on never-submit list, but has valid chain: {chain_conditionals}")
                        # Don't kill yet - let chain validation decide
                        continue
                
                result.decision = ValidationDecision.KILL
                result.failed_question = question
                result.failed_reason = self.QUESTIONS[question]['consequence_no']
                return result
        
        # All questions passed
        result.decision = ValidationDecision.PASS
        logger.info(f"7-Question Gate PASSED for finding: {finding.id}")
        return result


class FourGateValidator:
    """
    4-Gate Checklist: Sequential validation of finding quality.
    
    Gates are evaluated in order and should take increasing time:
    - Gate 0: Confirmed (30 sec) - HTTP evidence
    - Gate 1: Impact (2 min) - Real-world consequence
    - Gate 2: Dedup (5 min) - Check against known reports
    - Gate 3: Quality (10 min) - Report quality scoring
    """
    
    GATE_SPECS = {
        "confirmed": {
            "name": "Confirmed",
            "description": "Finding confirmed with real HTTP request/response",
            "estimated_time": "30 seconds",
            "checks": ["has_http_request", "has_http_response", "request_reproducible"],
        },
        "impact": {
            "name": "Impact Assessment",
            "description": "Impact affects real people/data, not just theoretical",
            "estimated_time": "2 minutes",
            "checks": ["describes_data_affected", "describes_user_impact", "has_proof_of_concept"],
        },
        "dedup": {
            "name": "Deduplication",
            "description": "Finding not already reported to the program",
            "estimated_time": "5 minutes",
            "checks": ["not_in_disclosed_reports", "unique_attack_vector", "not_duplicate_of_existing"],
        },
        "quality": {
            "name": "Report Quality",
            "description": "Report is well-written and submission-ready",
            "estimated_time": "10 minutes",
            "checks": ["has_clear_title", "has_detailed_description", "has_impact_statement", "has_cvss_score"],
        },
    }
    
    def __init__(self):
        """Initialize 4-gate validator."""
        self.results = {}
    
    def evaluate_gate_0_confirmed(self, finding: ValidationFinding) -> FourGateCheckpoint:
        """
        Gate 0: Is finding confirmed with real HTTP evidence?
        """
        checks = {
            "has_request": bool(finding.http_request),
            "has_response": bool(finding.http_response),
            "has_proof_url": bool(finding.proof_url),
        }
        
        # Need at least request+response or proof URL
        passed = (checks["has_request"] and checks["has_response"]) or checks["has_proof_url"]
        score = sum(checks.values()) / len(checks)
        
        gate = FourGateCheckpoint(
            gate_name="confirmed",
            passed=passed,
            score=score,
            details=checks,
        )
        
        if passed:
            gate.recommendation = "✓ Finding is confirmed with HTTP evidence"
        else:
            gate.recommendation = "✗ Missing HTTP request/response or proof URL"
        
        return gate
    
    def evaluate_gate_1_impact(self, finding: ValidationFinding) -> FourGateCheckpoint:
        """
        Gate 1: Does finding have real-world impact?
        """
        impact_signals = {
            "mentions_data": any(w in finding.impact.lower() for w in 
                                ["data", "access", "leak", "steal", "account", "session"]),
            "mentions_user": any(w in finding.impact.lower() for w in 
                               ["user", "attacker", "victim", "admin", "other"]),
            "has_cvss": finding.cvss_score is not None and finding.cvss_score > 3.0,
            "has_detailed_impact": len(finding.impact) > 100,
        }
        
        passed = impact_signals["mentions_data"] and impact_signals["mentions_user"]
        score = sum(impact_signals.values()) / len(impact_signals)
        
        gate = FourGateCheckpoint(
            gate_name="impact",
            passed=passed,
            score=score,
            details=impact_signals,
        )
        
        if passed:
            gate.recommendation = "✓ Impact is clearly demonstrated"
        else:
            gate.recommendation = "✗ Impact description lacks data/user impact details"
        
        return gate
    
    def evaluate_gate_2_dedup(
        self,
        finding: ValidationFinding,
        disclosed_reports: Optional[List[str]] = None
    ) -> FourGateCheckpoint:
        """
        Gate 2: Is finding unique (not already reported)?
        """
        disclosed_reports = disclosed_reports or []
        
        # Simplified dedup check - in production, would query HackerOne/Bugcrowd APIs
        is_duplicate = any(
            report_title.lower() in finding.title.lower()
            for report_title in disclosed_reports
        )
        
        # Check if attack vector is novel
        has_unique_vector = True
        if finding.proof_url:
            # Would check against historical reports here
            pass
        
        passed = not is_duplicate and has_unique_vector
        score = 1.0 if passed else 0.0
        
        gate = FourGateCheckpoint(
            gate_name="dedup",
            passed=passed,
            score=score,
            details={
                "is_duplicate": is_duplicate,
                "has_unique_vector": has_unique_vector,
            },
        )
        
        if passed:
            gate.recommendation = "✓ Finding appears unique"
        else:
            gate.recommendation = "✗ Finding may be duplicate of existing report"
        
        return gate
    
    def evaluate_gate_3_quality(self, finding: ValidationFinding) -> FourGateCheckpoint:
        """
        Gate 3: Is the report well-written and submission-ready?
        """
        quality_checks = {
            "title_clear": len(finding.title) > 10 and len(finding.title) < 200,
            "description_detailed": len(finding.description) > 200,
            "impact_explained": len(finding.impact) > 50,
            "has_cvss": finding.cvss_score is not None,
            "has_platform": finding.platform != "generic",
        }
        
        score = sum(quality_checks.values()) / len(quality_checks)
        passed = score >= 0.8  # Need 80%+ quality
        
        gate = FourGateCheckpoint(
            gate_name="quality",
            passed=passed,
            score=score,
            details=quality_checks,
        )
        
        if passed:
            gate.recommendation = f"✓ Report quality score: {score*100:.0f}%"
        else:
            gate.recommendation = f"✗ Report needs improvement. Quality: {score*100:.0f}%"
        
        return gate
    
    def evaluate_all(
        self,
        finding: ValidationFinding,
        disclosed_reports: Optional[List[str]] = None
    ) -> FourGateResult:
        """
        Run all 4 gates in sequence.
        
        Args:
            finding: Finding to validate
            disclosed_reports: List of disclosed report titles for dedup checking
            
        Returns:
            FourGateResult with all gate results
        """
        logger.info(f"Starting 4-Gate evaluation for finding: {finding.id}")
        
        result = FourGateResult()
        
        # Gate 0: Confirmed
        gate_0 = self.evaluate_gate_0_confirmed(finding)
        result.gates["confirmed"] = gate_0
        logger.info(f"Gate 0 (Confirmed): {gate_0.recommendation}")
        
        # Gate 1: Impact
        gate_1 = self.evaluate_gate_1_impact(finding)
        result.gates["impact"] = gate_1
        logger.info(f"Gate 1 (Impact): {gate_1.recommendation}")
        
        # Gate 2: Dedup
        gate_2 = self.evaluate_gate_2_dedup(finding, disclosed_reports)
        result.gates["dedup"] = gate_2
        logger.info(f"Gate 2 (Dedup): {gate_2.recommendation}")
        
        # Gate 3: Quality
        gate_3 = self.evaluate_gate_3_quality(finding)
        result.gates["quality"] = gate_3
        logger.info(f"Gate 3 (Quality): {gate_3.recommendation}")
        
        # Calculate overall score
        result.overall_quality_score = sum(g.score for g in result.gates.values()) / len(result.gates)
        result.passed_count = sum(1 for g in result.gates.values() if g.passed)
        
        logger.info(f"4-Gate evaluation complete. Passed: {result.passed_count}/4, Score: {result.overall_quality_score*100:.0f}%")
        
        return result


class NeverSubmitChecker:
    """
    Checks if a finding is on the never-submit list and validates chain conditionals.
    
    Some vulnerabilities should never be reported alone (e.g., self-XSS), but become
    valid when chained with other findings (e.g., self-XSS + stored XSS affecting others).
    """
    
    NEVER_SUBMIT_FINDINGS = {
        "Self-XSS": {
            "reason": "Only affects user who created it",
            "chain_conditionals": [
                "Stored XSS affects OTHER users",
                "Reflected XSS in trusted context",
            ],
        },
        "Open Redirect": {
            "reason": "No direct impact without follow-up attack",
            "chain_conditionals": [
                "OAuth code theft via redirect",
                "Password reset link poisoning",
                "Session fixation via redirect",
            ],
        },
        "SSRF DNS-only": {
            "reason": "No data exfiltration possible",
            "chain_conditionals": [
                "Internal service RCE access",
                "Cloud metadata service access",
                "Internal database access",
            ],
        },
        "Information Disclosure (Non-Sensitive)": {
            "reason": "Publicly available information",
            "chain_conditionals": [
                "Reveals internal architecture for other attacks",
                "Leaks API tokens/credentials",
            ],
        },
        "Branding Issue": {
            "reason": "Not a security vulnerability",
            "chain_conditionals": [],
        },
        "Best Practice Violation": {
            "reason": "Not exploitable in this program",
            "chain_conditionals": [],
        },
        "User-Behavior Dependent": {
            "reason": "Requires user interaction on admin accounts",
            "chain_conditionals": [
                "Works on public user accounts",
                "Automatic exploitation possible",
            ],
        },
        "Duplicate": {
            "reason": "Already reported",
            "chain_conditionals": [],
        },
    }
    
    @classmethod
    def is_never_submit(cls, vuln_type: str) -> bool:
        """Check if vuln type is on never-submit list."""
        return vuln_type in cls.NEVER_SUBMIT_FINDINGS
    
    @classmethod
    def get_chain_conditionals(cls, vuln_type: str) -> List[str]:
        """Get valid chain conditionals for a never-submit type."""
        if vuln_type in cls.NEVER_SUBMIT_FINDINGS:
            return cls.NEVER_SUBMIT_FINDINGS[vuln_type].get("chain_conditionals", [])
        return []
    
    @classmethod
    def is_chain_valid(cls, vuln_type: str, chain_description: str) -> bool:
        """
        Check if a chain makes a never-submit finding reportable.
        
        Args:
            vuln_type: Type of vulnerability
            chain_description: Description of how it chains to another finding
            
        Returns:
            True if chain is in the conditionals list
        """
        if not cls.is_never_submit(vuln_type):
            return True  # Not on never-submit list
        
        conditionals = cls.get_chain_conditionals(vuln_type)
        if not conditionals:
            return False  # No valid chains
        
        # Simple substring matching - in production, would use semantic matching
        chain_lower = chain_description.lower()
        for conditional in conditionals:
            if conditional.lower() in chain_lower:
                return True
        
        return False


class DecisionEngine:
    """
    Final decision engine combining 7-Question and 4-Gate results.
    
    Decision logic:
    - If 7-Question fails: KILL (non-negotiable)
    - If 4-Gate has failures: DOWNGRADE or KILL based on severity
    - If both pass: PASS
    """
    
    def __init__(self):
        """Initialize decision engine."""
        self.seven_question = SevenQuestionValidator()
        self.four_gate = FourGateValidator()
    
    def decide(
        self,
        finding: ValidationFinding,
        seven_q_answers: Dict[Gate7Question, bool],
        chain_conditionals: Optional[List[str]] = None,
        disclosed_reports: Optional[List[str]] = None,
    ) -> ValidationDecisionOutput:
        """
        Make final validation decision.
        
        Args:
            finding: Finding to validate
            seven_q_answers: Answers to 7 questions
            chain_conditionals: Valid chains if finding is on never-submit list
            disclosed_reports: List of disclosed reports for dedup
            
        Returns:
            ValidationDecisionOutput with decision and reasoning
        """
        logger.info(f"Starting validation decision for: {finding.id}")
        
        output = ValidationDecisionOutput(finding_id=finding.id, decision=ValidationDecision.PASS)
        
        # Step 1: 7-Question Gate
        seven_q_result = self.seven_question.evaluate(
            finding, seven_q_answers, chain_conditionals
        )
        output.seven_question_result = seven_q_result
        output.reasoning.append(f"7-Question Gate: {seven_q_result.decision.value.upper()}")
        
        if seven_q_result.decision == ValidationDecision.KILL:
            output.decision = ValidationDecision.KILL
            output.score = 0.0
            output.summary = f"KILL: {seven_q_result.failed_reason}"
            logger.info(f"Decision: KILL (7-Question Gate failed)")
            return output
        
        # Step 2: 4-Gate Checklist
        four_g_result = self.four_gate.evaluate_all(finding, disclosed_reports)
        output.four_gate_result = four_g_result
        
        # Analyze 4-gate results
        failed_gates = four_g_result.get_failed_gates()
        if failed_gates:
            output.reasoning.append(f"4-Gate failures: {', '.join(failed_gates)}")
            
            # Determine if downgrade or kill
            critical_gates = {"confirmed", "impact"}
            critical_failures = set(failed_gates) & critical_gates
            
            if critical_failures:
                output.decision = ValidationDecision.KILL
                output.score = 0.0
                output.summary = f"KILL: Critical gates failed: {', '.join(critical_failures)}"
                logger.info(f"Decision: KILL (critical gates failed)")
                return output
            else:
                # Non-critical failures = downgrade
                output.decision = ValidationDecision.DOWNGRADE
                output.score = four_g_result.overall_quality_score * 100
                output.downgrade_from = "P3"
                output.downgrade_to = "P4"
                output.downgrade_reason = f"Report quality issues in gates: {', '.join(failed_gates)}"
                output.summary = f"DOWNGRADE (P3→P4): {output.downgrade_reason}"
                logger.info(f"Decision: DOWNGRADE (non-critical gates failed)")
                return output
        
        # All gates passed
        output.decision = ValidationDecision.PASS
        output.score = four_g_result.overall_quality_score * 100
        output.summary = f"PASS: Finding meets all validation criteria"
        output.reasoning.append("All 4-gates passed")
        output.recommendations.append("Ready for report generation")
        logger.info(f"Decision: PASS (all gates passed)")
        
        return output
