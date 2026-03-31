"""
Integration Tests for HexStrike Complete Workflow
Tests end-to-end integration between tech detection and active testing.
"""

import pytest
import json
import os
import sys
import tempfile
import shutil
from unittest.mock import Mock, patch, MagicMock
from pathlib import Path

# Add parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from claude_bug_bounty.tech_detection import TechStackDetector, detect_tech_stack
from claude_bug_bounty.active_testing import ActiveTestingOrchestrator, TestResult


class TestEndToEndWorkflow:
    """End-to-end integration tests"""

    @pytest.fixture
    def temp_workspace(self):
        """Create temporary workspace"""
        temp_path = tempfile.mkdtemp(prefix="hexstrike_e2e_")
        yield temp_path
        shutil.rmtree(temp_path, ignore_errors=True)

    @patch('requests.Session.get')
    @patch('requests.Session.post')
    def test_django_target_full_workflow(self, mock_post, mock_get, temp_workspace):
        """Test complete workflow on Django target"""

        # Configure mocks
        mock_get.return_value = Mock(
            status_code=200,
            text="Django admin panel",
            headers={'X-Csrftoken': 'abc123', 'Set-Cookie': 'csrftoken=xyz'},
            cookies={'csrftoken': 'xyz'}
        )
        mock_post.return_value = Mock(
            status_code=200,
            text='{"id": 123, "username": "admin"}'
        )

        # Step 1: Tech Detection
        detector = TechStackDetector()
        tech_result = detector.detect_stack("https://django-app.com")

        # Step 2: Generate attack plan
        enhanced_result = detector._generate_recommendations(tech_result)
        attack_plan = detector.generate_attack_plan(enhanced_result)

        # Step 3: Execute active testing
        target_config = {
            "target_url": "https://django-app.com",
            "endpoints": ["https://django-app.com/api/users/123"],
            "vuln_classes": ["idor"],
            "attacker_token": "token123"
        }

        orchestrator = ActiveTestingOrchestrator(attacker_token="token123")

        # Mock IDOR tester
        orchestrator.idor_tester = Mock()
        orchestrator.idor_tester.test_endpoint.return_value = [
            TestResult(
                vulnerability_type="IDOR",
                target_url="https://django-app.com/api/users/123",
                is_vulnerable=True,
                confidence="high",
                ab_signal={"found_a": "IDOR found", "check_b": "Test B", "check_c": "Test C"}
            )
        ]
        orchestrator.auth_tester = Mock()
        orchestrator.auth_tester.test_endpoint.return_value = []
        orchestrator.ssrf_tester = Mock()
        orchestrator.ssrf_tester.test_endpoint.return_value = []
        orchestrator.graphql_tester = Mock()
        orchestrator.graphql_tester.test_endpoint.return_value = []

        # Run tests
        test_results = orchestrator.test_target(target_config)

        # Verify results
        assert test_results["phase"] == "phase3_active_testing"
        assert len(test_results["findings"]) > 0
        assert test_results["test_summary"]["vulnerabilities_found"] > 0


class TestAtoBChaining:
    """Test A to B Signal Method chaining"""

    def test_idor_read_to_write_chain(self):
        """Test A to B chain from IDOR read to write"""
        from claude_bug_bounty.active_testing import IDORTester

        tester = IDORTester()
        signal = tester._generate_ab_signal("idor_read", "https://target.com/api/users/123")

        assert "found_a" in signal
        assert "check_b" in signal
        assert "check_c" in signal

    def test_ssrf_dns_to_internal_chain(self):
        """Test A to B chain from SSRF DNS to internal access"""
        result = TestResult(
            vulnerability_type="SSRF",
            target_url="https://target.com/api/fetch",
            is_vulnerable=True,
            confidence="high",
            ab_signal={
                "found_a": "DNS callback confirmed",
                "check_b": "Test internal metadata",
                "check_c": "Try internal port scanning",
                "priority": "critical"
            }
        )

        assert result.ab_signal["priority"] == "critical"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
