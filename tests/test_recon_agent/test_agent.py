import pytest
from agents.recon_agent import ReconAgent, ReconPhase

def test_recon_agent_initialization():
    agent = ReconAgent(target="example.com")
    assert agent.target == "example.com"
    assert agent.current_phase == ReconPhase.PASSIVE

@pytest.mark.asyncio
async def test_recon_agent_transitions():
    agent = ReconAgent(target="example.com")
    await agent.run()
    assert agent.current_phase == ReconPhase.COMPLETE
