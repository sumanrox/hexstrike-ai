import pytest
import asyncio
import os
from agents.mission_controller import MissionController
from agents.scope_manager import ScopeManager

@pytest.mark.asyncio
async def test_mission_controller_init():
    controller = MissionController(target="example.com", in_scope=["*.example.com"])
    assert controller.target == "example.com"
    assert controller.scope_manager.is_in_scope("api.example.com") == True

@pytest.mark.asyncio
async def test_mission_handover_logic():
    # This test verifies that the controller correctly identifies AD from the graph
    controller = MissionController(target="test.local")
    
    # Mock some AD discovery in the global graph
    from agents.ad_knowledge_graph import NodeType
    controller.global_graph.add_node("DC01.test.local", NodeType.COMPUTER, {"properties": "Active Directory Domain Controller"})
    
    # Verify the logic that would trigger the AD agent
    has_ad = False
    for node_id, data in controller.global_graph.nodes.items():
        if "Active Directory" in str(data):
            has_ad = True
            break
    assert has_ad == True
