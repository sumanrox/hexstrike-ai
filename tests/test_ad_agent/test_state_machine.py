import pytest
from agents.ad_state_machine import ADStateMachine, Phase

def test_transition_logic():
    sm = ADStateMachine()
    assert sm.current_phase == Phase.INITIAL
    sm.transition(Phase.RECON)
    assert sm.current_phase == Phase.RECON
    
    with pytest.raises(ValueError):
        sm.transition(Phase.PERSISTENCE) # Invalid jump from RECON
