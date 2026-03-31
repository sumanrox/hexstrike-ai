from agents.ad_specialists import ReconSpecialist, AccessSpecialist, LateralSpecialist, EscalationSpecialist
from agents.ad_knowledge_graph import ADKnowledgeGraph, NodeType

def test_recon_specialist_updates_graph():
    graph = ADKnowledgeGraph()
    specialist = ReconSpecialist(graph)
    # Mock data injection
    specialist.report_discovery("DC-01", "10.0.0.1")
    assert "DC-01" in graph.nodes

def test_recon_techniques_registration():
    graph = ADKnowledgeGraph()
    specialist = ReconSpecialist(graph)
    assert "nmap" in specialist.techniques
    assert "enum4linux" in specialist.techniques

def test_access_techniques_registration():
    graph = ADKnowledgeGraph()
    specialist = AccessSpecialist(graph)
    assert "password_spray" in specialist.techniques
    assert "asrep_roast" in specialist.techniques

def test_lateral_techniques_registration():
    graph = ADKnowledgeGraph()
    specialist = LateralSpecialist(graph)
    assert "pth" in specialist.techniques
    assert "relay" in specialist.techniques

def test_escalation_techniques_registration():
    graph = ADKnowledgeGraph()
    specialist = EscalationSpecialist(graph)
    assert "adcs" in specialist.techniques
    assert "rbcd" in specialist.techniques

def test_persistence_techniques_registration():
    from agents.ad_specialists import PersistenceSpecialist
    graph = ADKnowledgeGraph()
    specialist = PersistenceSpecialist(graph)
    assert "golden_ticket" in specialist.techniques

def test_escalation_specialist_discovery():
    graph = ADKnowledgeGraph()
    specialist = EscalationSpecialist(graph)
    specialist.report_adcs_template("ESC1_Template", "CERT-SRV")
    assert "ESC1_Template" in graph.nodes
