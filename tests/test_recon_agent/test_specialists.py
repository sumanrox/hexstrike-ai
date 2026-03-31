import pytest
from agents.recon_specialists import SubdomainSpecialist, DiscoverySpecialist

def test_subdomain_specialist_init():
    spec = SubdomainSpecialist()
    assert "subfinder" in spec.tools
    assert "assetfinder" in spec.tools

def test_discovery_specialist_init():
    spec = DiscoverySpecialist()
    assert "dnsx" in spec.tools
    assert "httpx" in spec.tools
