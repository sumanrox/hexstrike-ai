#!/usr/bin/env python3
"""
HexStrike AI Test Suite
Comprehensive unit and integration tests for the HexStrike AI platform.

This package contains tests organized by component:
- test_phases.py: Tech detection and active testing
- test_recon_phases.py: Reconnaissance pipeline phases
- test_integration.py: End-to-end integration tests
- test_hexstrike_execution.py: Server API execution tests
- test_fault_tolerance.py: Fault tolerance and resilience tests
- test_security.py: Security-specific tests
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Add claude-bug-bounty to path
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'claude-bug-bounty'
))
