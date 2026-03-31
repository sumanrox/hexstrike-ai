from enum import Enum

class Phase(Enum):
    INITIAL = 0
    RECON = 1
    INITIAL_ACCESS = 2
    CREDENTIAL_ACCESS = 3
    PRIVESC = 4
    LATERAL_MOVE = 5
    FOREST_COMP = 6
    PERSISTENCE = 7
    COMPLETE = 8

class ADStateMachine:
    def __init__(self):
        self.current_phase = Phase.INITIAL

    def transition(self, next_phase: Phase):
        # Only allow sequential transitions or jumps to COMPLETE
        if next_phase == Phase.COMPLETE:
            self.current_phase = next_phase
            return
            
        if next_phase.value == self.current_phase.value + 1:
            self.current_phase = next_phase
        else:
            raise ValueError(f"Invalid transition from {self.current_phase} to {next_phase}")
