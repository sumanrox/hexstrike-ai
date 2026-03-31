import pytest
from agents.scope_manager import ScopeManager

def test_scope_wildcard():
    sm = ScopeManager(in_scope=["*.example.com", "10.0.0.0/24"])
    assert sm.is_in_scope("api.example.com") == True
    assert sm.is_in_scope("10.0.0.5") == True
    assert sm.is_in_scope("malicious.com") == False

def test_out_of_scope():
    sm = ScopeManager(in_scope=["*.example.com"], out_scope=["dev.example.com"])
    assert sm.is_in_scope("api.example.com") == True
    assert sm.is_in_scope("dev.example.com") == False
