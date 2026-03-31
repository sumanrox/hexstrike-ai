"""
Decision output formatting and utilities for validation results.

Converts validation decisions into human-readable reports and structured
output suitable for different platforms (HackerOne, Bugcrowd, etc.).
"""

import logging
from typing import Dict, List, Optional
from datetime import datetime

from validation.gates import ValidationDecisionOutput, ValidationDecision

logger = logging.getLogger(__name__)


class DecisionFormatter:
    """Format validation decisions for various output targets."""
    
    @staticmethod
    def format_pass_report(decision: ValidationDecisionOutput) -> str:
        """
        Format a PASS decision for display.
        
        Returns:
            Human-readable pass report
        """
        report = f"""
╔════════════════════════════════════════════════════════════════════════════════╗
║                          ✅ VALIDATION PASSED                                 ║
╚════════════════════════════════════════════════════════════════════════════════╝

Finding ID: {decision.finding_id}
Decision:   PASS
Score:      {decision.score:.1f}%
Timestamp:  {decision.timestamp.isoformat()}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

7-QUESTION GATE RESULT: ✅ PASSED
"""
        if decision.seven_question_result:
            for q, answer in decision.seven_question_result.questions.items():
                status = "✓" if answer else "✗"
                report += f"  {status} {q.value}: {answer}\n"
        
        report += f"""
4-GATE CHECKLIST RESULTS: ✅ ALL PASSED ({decision.four_gate_result.passed_count if decision.four_gate_result else 0}/4)
"""
        if decision.four_gate_result:
            for gate_name, gate in decision.four_gate_result.gates.items():
                status = "✓" if gate.passed else "✗"
                report += f"  {status} {gate_name.upper()}: {gate.recommendation} (Score: {gate.score*100:.0f}%)\n"
        
        report += f"""
RECOMMENDATION: 🚀 Ready for submission
- All validation criteria met
- Finding is confirmed with evidence
- Impact is clearly demonstrated
- Report quality is excellent

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Next Step: Generate report and submit to platform
"""
        return report
    
    @staticmethod
    def format_kill_report(decision: ValidationDecisionOutput) -> str:
        """
        Format a KILL decision for display.
        
        Returns:
            Human-readable kill report
        """
        report = f"""
╔════════════════════════════════════════════════════════════════════════════════╗
║                          ❌ VALIDATION FAILED - KILL                           ║
╚════════════════════════════════════════════════════════════════════════════════╝

Finding ID: {decision.finding_id}
Decision:   KILL
Score:      {decision.score:.1f}%
Timestamp:  {decision.timestamp.isoformat()}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

REASON: {decision.summary}

"""
        if decision.seven_question_result and decision.seven_question_result.failed_question:
            report += f"""7-QUESTION GATE FAILURE:
  Failed on: {decision.seven_question_result.failed_question.value}
  Reason: {decision.seven_question_result.failed_reason}

"""
        
        if decision.four_gate_result:
            failed_gates = decision.four_gate_result.get_failed_gates()
            if failed_gates:
                report += f"""4-GATE FAILURES:
  Failed gates: {', '.join(failed_gates)}

"""
        
        report += f"""RECOMMENDATION: 🛑 DO NOT SUBMIT
- This finding does not meet minimum reporting criteria
- Would likely be rejected by the program
- Better to focus resources elsewhere

REASONING:
"""
        for reason in decision.reasoning:
            report += f"  • {reason}\n"
        
        report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Next Step: Move to next target. Don't waste time on this finding.
"""
        return report
    
    @staticmethod
    def format_downgrade_report(decision: ValidationDecisionOutput) -> str:
        """
        Format a DOWNGRADE decision for display.
        
        Returns:
            Human-readable downgrade report
        """
        report = f"""
╔════════════════════════════════════════════════════════════════════════════════╗
║                     ⚠️  VALIDATION CONDITIONAL - DOWNGRADE                    ║
╚════════════════════════════════════════════════════════════════════════════════╝

Finding ID: {decision.finding_id}
Decision:   DOWNGRADE ({decision.downgrade_from} → {decision.downgrade_to})
Score:      {decision.score:.1f}%
Timestamp:  {decision.timestamp.isoformat()}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

DOWNGRADE REASON: {decision.downgrade_reason}

"""
        if decision.four_gate_result:
            failed_gates = decision.four_gate_result.get_failed_gates()
            report += f"""QUALITY ISSUES:
  Gates requiring improvement: {', '.join(failed_gates)}

  Breakdown:
"""
            for gate_name, gate in decision.four_gate_result.gates.items():
                status = "✓" if gate.passed else "✗"
                report += f"    {status} {gate_name.upper()}: {gate.recommendation}\n"
        
        report += f"""
RECOMMENDATION: ⚠️  Conditional Submission
- Finding is valid but report quality needs improvement
- Fixing the marked issues could earn higher bounty
- Program will likely accept but may ask for revisions

SUGGESTED IMPROVEMENTS:
"""
        for rec in decision.recommendations:
            report += f"  • {rec}\n"
        
        report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Next Step: Fix issues listed above and re-validate, or submit as-is for quick resolution
"""
        return report
    
    @staticmethod
    def format_decision(decision: ValidationDecisionOutput) -> str:
        """
        Format any validation decision based on its type.
        
        Returns:
            Formatted report
        """
        if decision.decision == ValidationDecision.PASS:
            return DecisionFormatter.format_pass_report(decision)
        elif decision.decision == ValidationDecision.KILL:
            return DecisionFormatter.format_kill_report(decision)
        elif decision.decision == ValidationDecision.DOWNGRADE:
            return DecisionFormatter.format_downgrade_report(decision)
        else:
            return f"Unknown decision: {decision.decision}"


class ValidationReport:
    """
    Generate comprehensive validation reports.
    
    Includes:
    - Executive summary
    - Gate-by-gate analysis
    - Decision justification
    - Recommendations
    - Next steps
    """
    
    @staticmethod
    def generate_summary(
        decisions: Dict[str, ValidationDecisionOutput],
        verbose: bool = False
    ) -> str:
        """
        Generate summary of validation batch.
        
        Args:
            decisions: Dict mapping finding ID to decision
            verbose: If True, include full details; else just summary
            
        Returns:
            Summary report
        """
        pass_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.PASS)
        kill_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.KILL)
        down_count = sum(1 for d in decisions.values() if d.decision == ValidationDecision.DOWNGRADE)
        total = len(decisions)
        
        avg_score = sum(d.score for d in decisions.values()) / total if total > 0 else 0
        
        report = f"""
╔════════════════════════════════════════════════════════════════════════════════╗
║                     VALIDATION BATCH SUMMARY                                  ║
╚════════════════════════════════════════════════════════════════════════════════╝

FINDINGS VALIDATED: {total}
  ✅ PASS:       {pass_count} ({pass_count*100/total:.0f}%)
  ❌ KILL:       {kill_count} ({kill_count*100/total:.0f}%)
  ⚠️  DOWNGRADE: {down_count} ({down_count*100/total:.0f}%)

AVERAGE SCORE: {avg_score:.1f}%

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
        
        if verbose:
            report += f"\nDETAILED BREAKDOWN:\n\n"
            
            # Organize by decision
            by_decision = {}
            for finding_id, decision in decisions.items():
                key = decision.decision.value
                if key not in by_decision:
                    by_decision[key] = []
                by_decision[key].append((finding_id, decision))
            
            # Report each group
            for decision_type in [ValidationDecision.PASS.value, ValidationDecision.KILL.value, ValidationDecision.DOWNGRADE.value]:
                if decision_type not in by_decision:
                    continue
                
                items = by_decision[decision_type]
                report += f"\n{decision_type.upper()} ({len(items)}):\n"
                for finding_id, decision in items:
                    report += f"  • {finding_id}\n"
                    report += f"    Score: {decision.score:.1f}%\n"
                    if decision.summary:
                        report += f"    Summary: {decision.summary}\n"
        
        report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

ACTIONS:
  1. Review {kill_count} KILL findings for learning opportunities
  2. Fix {down_count} DOWNGRADE findings to improve scores
  3. Prepare {pass_count} PASS findings for reporting

"""
        return report


# Example validation findings for testing
EXAMPLE_FINDINGS = {
    "valid-idor": {
        "title": "IDOR in user profile endpoint",
        "description": "User IDs are sequential and can be enumerated to access other users' profiles",
        "vuln_type": "IDOR",
        "impact": "Attackers can read any user's profile data including email and phone number",
        "cvss_score": 6.5,
        "has_request": True,
        "has_response": True,
    },
    "self-xss": {
        "title": "Self-XSS in profile bio field",
        "description": "JavaScript is executed when user updates their bio",
        "vuln_type": "Self-XSS",
        "impact": "Only affects the user who created it",
        "cvss_score": 2.1,
        "has_request": True,
        "has_response": True,
    },
    "open-redirect": {
        "title": "Open Redirect in redirect parameter",
        "description": "Arbitrary URLs can be passed to redirect parameter",
        "vuln_type": "Open Redirect",
        "impact": "Could be used for phishing",
        "cvss_score": 0.0,
        "has_request": False,
        "has_response": False,
    },
}
