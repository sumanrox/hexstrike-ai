import pytest
from agents.recon_brain import ReconBrain

def test_recon_brain_scoring():
    brain = ReconBrain()
    
    high_value = {
        "url": "https://jira.corp.com/api/v1/user?id=123",
        "status_code": 200,
        "tech": "Jira, Java"
    }
    
    low_value = {
        "url": "https://example.com/static/index.html",
        "status_code": 200,
        "tech": "Nginx"
    }
    
    assert brain.score_target(high_value) > brain.score_target(low_value)

def test_prioritize_targets():
    brain = ReconBrain()
    targets = [
        {"url": "low.com", "status_code": 404},
        {"url": "high.com?id=1", "status_code": 200, "tech": "SAP"}
    ]
    prioritized = brain.prioritize_targets(targets)
    assert prioritized[0]["url"] == "high.com?id=1"
