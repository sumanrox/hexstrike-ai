import logging

logger = logging.getLogger(__name__)

class ReconBrain:
    def __init__(self):
        self.high_value_tech = ["jira", "jenkins", "confluence", "sap", "oracle"]
        self.interesting_params = ["id", "url", "file", "path", "dir", "cmd", "exec"]

    def score_target(self, target_data: dict) -> float:
        """Calculate an attack surface score for a discovered host or URL."""
        score = 0.0
        
        # 1. Status Code Scoring
        status = target_data.get("status_code", 0)
        if status == 200:
            score += 50
        elif status in [401, 403]:
            score += 30  # Bypass candidates
        
        # 2. Technology Scoring
        tech = str(target_data.get("tech", "")).lower()
        for t in self.high_value_tech:
            if t in tech:
                score += 100
                break
        
        # 3. Complexity/Parameter Scoring
        url = target_data.get("url", "").lower()
        if "?" in url:
            score += 20
            for param in self.interesting_params:
                if f"{param}=" in url:
                    score += 15
        
        # 4. Environment Scoring
        if any(keyword in url for keyword in ["dev", "staging", "test", "internal"]):
            score += 40
            
        return score

    def prioritize_targets(self, targets: list) -> list:
        """Sort targets by their calculated score."""
        scored_targets = []
        for t in targets:
            score = self.score_target(t)
            t["recon_score"] = score
            scored_targets.append(t)
            
        return sorted(scored_targets, key=lambda x: x["recon_score"], reverse=True)
