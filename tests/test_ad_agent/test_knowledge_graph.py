import os
import pytest
from agents.ad_knowledge_graph import ADKnowledgeGraph, NodeType, EdgeType

def test_add_node_and_edge():
    test_path = "test_graph.json"
    if os.path.exists(test_path): os.remove(test_path)
    
    graph = ADKnowledgeGraph(storage_path=test_path)
    graph.add_node("DOMAIN_CONTROLLER", NodeType.COMPUTER, {"ip": "10.0.0.1"})
    graph.add_node("SVC_ADMIN", NodeType.USER)
    graph.add_edge("SVC_ADMIN", "DOMAIN_CONTROLLER", EdgeType.ADMIN_TO, {"weight": 0.1})
    
    assert "DOMAIN_CONTROLLER" in graph.nodes
    assert "SVC_ADMIN" in graph.nodes
    assert len(graph.edges) == 1
    
    if os.path.exists(test_path): os.remove(test_path)

def test_pathfinding_to_da():
    test_path = "test_graph_path.json"
    if os.path.exists(test_path): os.remove(test_path)
    
    graph = ADKnowledgeGraph(storage_path=test_path)
    graph.add_node("USER", NodeType.USER)
    graph.add_node("DC", NodeType.COMPUTER)
    graph.add_edge("USER", "DC", EdgeType.ADMIN_TO)
    
    path = graph.find_path("USER", NodeType.COMPUTER)
    assert len(path) > 0
