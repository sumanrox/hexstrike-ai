from agents.ad_decision_brain import ADDecisionBrain

def test_calculate_score():
    brain = ADDecisionBrain()
    # High reward, low risk
    score_high = brain.calculate_score(reward=100, risk=10, aggression=1)
    # Low reward, high risk
    score_low = brain.calculate_score(reward=10, risk=90, aggression=2)
    
    assert score_high > score_low
