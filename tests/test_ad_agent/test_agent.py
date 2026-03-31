from agents.ad_pentest_agent import ADPentestAgent
from agents.ad_state_machine import Phase

def test_agent_initialization():
    agent = ADPentestAgent(domain="corp.local")
    assert agent.domain == "corp.local"
    assert agent.state_machine.current_phase == Phase.INITIAL
    assert 'recon' in agent.specialists
    assert 'access' in agent.specialists
    assert 'persistence' in agent.specialists
