"""
Validation package: 7-Question Gate, 4-Gate Checklist, decision engine.

This package contains all validation logic for determining if findings
should be reported, killed, or downgraded before submission.

Main exports:
- gates: SevenQuestionValidator, FourGateValidator, DecisionEngine
- decision_output: DecisionFormatter, ValidationReport
"""

from validation.gates import (
    SevenQuestionValidator,
    FourGateValidator,
    NeverSubmitChecker,
    DecisionEngine,
    ValidationFinding,
    ValidationDecisionOutput,
    ValidationDecision,
    Gate7Question,
    SevenQuestionResult,
    FourGateResult,
)

from validation.decision_output import (
    DecisionFormatter,
    ValidationReport,
)

__all__ = [
    # Validators
    "SevenQuestionValidator",
    "FourGateValidator",
    "NeverSubmitChecker",
    "DecisionEngine",
    
    # Data classes
    "ValidationFinding",
    "ValidationDecisionOutput",
    "ValidationDecision",
    "Gate7Question",
    "SevenQuestionResult",
    "FourGateResult",
    
    # Formatters
    "DecisionFormatter",
    "ValidationReport",
]
