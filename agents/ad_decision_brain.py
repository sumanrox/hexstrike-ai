from enum import Enum

class RiskLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class ADDecisionBrain:
    def __init__(self, reward_weight=1.0, risk_weight=1.5):
        self.reward_weight = reward_weight
        self.risk_weight = risk_weight
        self.edr_detected = False
        self.honeypots_identified = []
        self.stealth_mode = False

    def profile_environment(self, findings: dict):
        """Update brain state based on environment discoveries (e.g. EDR, Defender)."""
        if "SentinelOne" in str(findings) or "CrowdStrike" in str(findings):
            self.edr_detected = True
            self.stealth_mode = True
            self.risk_weight = 3.0 # Significantly penalize high-risk actions

    def calculate_score(self, reward: float, risk: float, aggression: float) -> float:
        """Calculate probabilistic score for an action."""
        if self.stealth_mode:
            aggression *= 2.0 # Penalize aggression in stealth mode
            
        return (reward * self.reward_weight) - (risk * aggression * self.risk_weight)

    def should_proceed(self, action_id: str, score: float) -> bool:
        """Determine if an action should be executed based on score threshold."""
        threshold = 0.0 if not self.stealth_mode else 20.0
        return score > threshold
