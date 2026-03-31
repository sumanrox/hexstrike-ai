"""
Comprehensive Unit Tests for HexStrike Phase 2 & 3 Implementation
Tests for recon pipeline, tech detection, and active testing modules.
"""

import pytest
import json
import os
import sys
import tempfile
import shutil
from unittest.mock import Mock, patch, MagicMock, call
from datetime import datetime
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import modules to test
from claude_bug_bounty.tech_detection import (
    TechStackDetector, detect_tech_stack, TechnologyStack, TechStackResult
)
from claude_bug_bounty.active_testing import (
    IDORTester, AuthBypassTester, SSRFTester, GraphQLTester,
    ActiveTestingOrchestrator, TestResult, VulnType
)


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def temp_dir():
    """Create a temporary directory for test outputs"""
    temp_path = tempfile.mkdtemp(prefix="hexstrike_test_")
    yield temp_path
    shutil.rmtree(temp_path, ignore_errors=True)


@pytest.fixture
def mock_response():
    """Create a mock HTTP response"""
    def _create_response(status_code=200, text="", headers=None, cookies=None):
        response = Mock()
        response.status_code = status_code
        response.text = text
        response.headers = headers or {}
        response.cookies = cookies or {}
        return response
    return _create_response


@pytest.fixture
def sample_tech_result():
    """Create a sample tech detection result"""
    return TechStackResult(
        url="https://example.com",
        detected_technologies=[
            {
                "technology": TechnologyStack.DJANGO.value,
                "confidence": 85,
                "evidence": ["Header: x-csrftoken"],
                "primary_vulns": ["idor", "ssti"],
                "testing_focus": ["ModelViewSet IDOR"],
                "priority": "high",
                "description": "Django - Check ModelViewSet for IDOR"
            }
        ],
        confidence_score=85.0
    )


@pytest.fixture
def sample_target_config():
    """Create a sample target configuration for active testing"""
    return {
        "target_url": "https://target.com",
        "endpoints": [
            "https://target.com/api/users/123",
            "https://target.com/api/orders/456"
        ],
        "protected_endpoints": [
            "https://target.com/api/admin/users"
        ],
        "url_params": [
            {"url": "https://target.com/api/fetch", "method": "GET", "param": "url"},
            {"url": "https://target.com/api/webhook", "method": "POST", "param": "callback"}
        ],
        "graphql_endpoints": [
            "https://target.com/graphql"
        ],
        "vuln_classes": ["idor", "ssrf", "graphql"],
        "attacker_token": "attacker_token_123",
        "victim_token": "victim_token_456",
        "victim_user_id": "789",
        "callback_server": "test.interact.sh"
    }


# =============================================================================
# TECH STACK DETECTION TESTS
# =============================================================================

class TestTechStackDetection:
    """Test suite for TechStackDetector"""

    def test_detector_initialization(self):
        """Test TechStackDetector initializes correctly"""
        detector = TechStackDetector(timeout=15)
        assert detector.timeout == 15
        assert 'User-Agent' in detector.session.headers

    @patch('requests.Session.get')
    def test_detect_django_from_headers(self, mock_get, mock_response):
        """Test Django detection from response headers"""
        # Setup mock response with Django signatures
        mock_resp = mock_response(
            status_code=200,
            text="<html></html>",
            headers={
                'X-Csrftoken': 'abc123',
                'X-Frame-Options': 'DENY'
            }
        )
        mock_get.return_value = mock_resp

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        assert len(result.detected_technologies) > 0
        tech_names = [t["technology"] for t in result.detected_technologies]
        assert TechnologyStack.DJANGO.value in tech_names

    @patch('requests.Session.get')
    def test_detect_rails_from_cookies(self, mock_get, mock_response):
        """Test Rails detection from cookies"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = ""
        mock_resp.headers = {}
        mock_resp.cookies = {'_session_id': 'abc123', '_csrf_token': 'xyz'}
        mock_get.return_value = mock_resp

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        tech_names = [t["technology"] for t in result.detected_technologies]
        assert TechnologyStack.RUBY_ON_RAILS.value in tech_names

    @patch('requests.Session.get')
    def test_detect_flask_from_body(self, mock_get, mock_response):
        """Test Flask detection from response body patterns"""
        mock_resp = mock_response(
            status_code=200,
            text="Powered by Flask and Jinja2",
            headers={'Server': 'Werkzeug'}
        )
        mock_get.return_value = mock_resp

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        tech_names = [t["technology"] for t in result.detected_technologies]
        assert TechnologyStack.FLASK.value in tech_names

    @patch('requests.Session.get')
    def test_detect_graphql_endpoint(self, mock_get, mock_response):
        """Test GraphQL detection from endpoint availability"""
        # First call is main URL
        main_resp = mock_response(status_code=200, text="")
        # Second call is /graphql endpoint
        graphql_resp = mock_response(
            status_code=200,
            text='{"data": {"__schema": {}}}'
        )
        mock_get.side_effect = [main_resp, graphql_resp]

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        tech_names = [t["technology"] for t in result.detected_technologies]
        assert TechnologyStack.GRAPHQL.value in tech_names

    @patch('requests.Session.get')
    def test_confidence_scoring(self, mock_get, mock_response):
        """Test confidence scoring based on evidence"""
        # Multiple indicators should give high confidence
        mock_resp = mock_response(
            status_code=200,
            text="django csrfmiddlewaretoken",
            headers={
                'X-Csrftoken': 'abc',
                'Set-Cookie': 'csrftoken=xyz; sessionid=123'
            }
        )
        mock_get.return_value = mock_resp

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        assert result.confidence_score > 50
        for tech in result.detected_technologies:
            assert tech["confidence"] > 0

    @patch('requests.Session.get')
    def test_no_detection_for_plain_site(self, mock_get, mock_response):
        """Test no technologies detected for plain site"""
        mock_resp = mock_response(
            status_code=200,
            text="<html><body>Hello</body></html>",
            headers={'Content-Type': 'text/html'}
        )
        mock_get.return_value = mock_resp

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        assert len(result.detected_technologies) == 0
        assert result.confidence_score == 0

    @patch('requests.Session.get')
    def test_error_handling(self, mock_get):
        """Test error handling for failed requests"""
        from requests.exceptions import RequestException
        mock_get.side_effect = RequestException("Connection failed")

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        assert "error" in result.tech_fingerprints
        assert len(result.detected_technologies) == 0

    def test_vulnerability_mapping(self, sample_tech_result):
        """Test vulnerability mapping for detected tech"""
        detector = TechStackDetector()
        result = detector._generate_recommendations(sample_tech_result)

        assert len(result.primary_bug_classes) > 0
        assert "idor" in result.primary_bug_classes
        assert len(result.testing_recommendations) > 0

    def test_attack_plan_generation(self, sample_tech_result):
        """Test attack plan generation"""
        detector = TechStackDetector()
        result = detector._generate_recommendations(sample_tech_result)
        plan = detector.generate_attack_plan(result)

        assert "target" in plan
        assert "detected_technologies" in plan
        assert "test_phases" in plan
        assert len(plan["test_phases"]) > 0

    def test_get_test_methods(self):
        """Test getting test methods for vulnerability classes"""
        detector = TechStackDetector()

        sqli_methods = detector._get_test_methods("sqli")
        assert len(sqli_methods) > 0
        assert any("UNION" in m for m in sqli_methods)

        ssrf_methods = detector._get_test_methods("ssrf")
        assert any("internal" in m.lower() for m in ssrf_methods)

    def test_get_recommended_tools(self):
        """Test getting recommended tools for vulnerabilities"""
        detector = TechStackDetector()

        idor_tools = detector._get_recommended_tools("idor")
        assert "Burp Suite Autorize" in idor_tools

        ssrf_tools = detector._get_recommended_tools("ssrf")
        assert "interactsh" in ssrf_tools


class TestDetectTechStackFunction:
    """Test the convenience function"""

    @patch('claude_bug_bounty.tech_detection.TechStackDetector')
    def test_detect_tech_stack_function(self, mock_detector_class):
        """Test the detect_tech_stack convenience function"""
        mock_detector = Mock()
        mock_detector.detect_stack.return_value = TechStackResult(
            url="https://test.com",
            detected_technologies=[{"technology": "django", "confidence": 80}],
            primary_bug_classes=["idor"],
            testing_recommendations=[{"vulnerability": "idor"}],
            confidence_score=80.0
        )
        mock_detector_class.return_value = mock_detector

        result = detect_tech_stack("https://test.com", timeout=5)

        assert result["success"] is True
        assert result["url"] == "https://test.com"
        assert len(result["detected_technologies"]) > 0
        assert "attack_plan" in result


# =============================================================================
# IDOR TESTER TESTS
# =============================================================================

class TestIDORTester:
    """Test suite for IDORTester"""

    @patch('requests.Session.request')
    def test_id_swap_vulnerability_found(self, mock_request):
        """Test ID swapping detection"""
        # Setup mock response indicating successful ID swap
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"email": "victim@example.com", "username": "victim"}'
        mock_request.return_value = mock_resp

        tester = IDORTester(attacker_token="token123")
        results = tester.test_endpoint(
            "https://target.com/api/users/123?id=456",
            method="GET",
            attacker_session="token123",
            victim_id="789"
        )

        vulnerable_results = [r for r in results if r.is_vulnerable]
        assert len(vulnerable_results) > 0

    @patch('requests.Session.request')
    def test_uuid_enumeration(self, mock_request):
        """Test UUID enumeration detection"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": {"user": {"email": "test@test.com"}}}}'
        mock_request.return_value = mock_resp

        tester = IDORTester()
        results = tester.test_endpoint(
            "https://target.com/api/users/550e8400-e29b-41d4-a716-446655440000"
        )

        uuid_tests = [r for r in results if "UUID" in r.vulnerability_type]
        assert len(uuid_tests) > 0

    @patch('requests.Session.request')
    def test_encoded_id_bypass(self, mock_request):
        """Test base64 encoded ID bypass"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"id": 123, "data": "sensitive"}'
        mock_request.return_value = mock_resp

        tester = IDORTester()
        result = tester._test_encoded_id(
            "https://target.com/api/resource?id=123",
            "GET"
        )

        assert isinstance(result, TestResult)

    @patch('requests.Session.post')
    def test_graphql_node_idor(self, mock_post):
        """Test GraphQL node() IDOR"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": {"node": {"email": "victim@test.com"}}}}'
        mock_post.return_value = mock_resp

        tester = IDORTester()
        result = tester._test_graphql_node("https://target.com/graphql")

        assert isinstance(result, TestResult)

    @patch('requests.Session.request')
    def test_api_version_downgrade(self, mock_request):
        """Test API version downgrade vulnerability"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": "success"}'
        mock_request.return_value = mock_resp

        tester = IDORTester()
        result = tester._test_api_version_downgrade(
            "https://target.com/api/v2/users/123",
            "GET"
        )

        assert isinstance(result, TestResult)
        assert result.vulnerability_type == "IDOR (API Version Downgrade)"

    def test_ab_signal_generation(self):
        """Test A→B signal generation"""
        tester = IDORTester()
        signal = tester._generate_ab_signal("idor_read", "https://target.com/api/users")

        assert "found_a" in signal
        assert "check_b" in signal
        assert "check_c" in signal
        assert signal["priority"] == "high"


# =============================================================================
# AUTH BYPASS TESTER TESTS
# =============================================================================

class TestAuthBypassTester:
    """Test suite for AuthBypassTester"""

    @patch('requests.Session.get')
    def test_sibling_endpoint_check(self, mock_get):
        """Test sibling endpoint authentication bypass"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": "accessible"}'
        mock_get.return_value = mock_resp

        tester = AuthBypassTester(token="auth_token")
        results = tester.test_endpoint(
            "https://target.com",
            "https://target.com/api/users/123/protected"
        )

        vulnerable = [r for r in results if r.is_vulnerable]
        assert len(vulnerable) > 0

    @patch('requests.get')
    def test_no_auth_header(self, mock_get):
        """Test endpoint without authentication header"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": "no auth required"}'
        mock_get.return_value = mock_resp

        tester = AuthBypassTester(token="token")
        result = tester._test_no_auth("https://target.com/api/protected")

        assert isinstance(result, TestResult)


# =============================================================================
# SSRF TESTER TESTS
# =============================================================================

class TestSSRFTester:
    """Test suite for SSRFTester"""

    def test_ssrf_payloads_structure(self):
        """Test SSRF payload categories exist"""
        tester = SSRFTester()

        assert "internal" in tester.SSRF_PAYLOADS
        assert "cloud_metadata" in tester.SSRF_PAYLOADS
        assert "bypass_techniques" in tester.SSRF_PAYLOADS

        assert len(tester.SSRF_PAYLOADS["internal"]) > 0
        assert "http://127.0.0.1:80" in tester.SSRF_PAYLOADS["internal"]
        assert "http://169.254.169.254/latest/meta-data/" in tester.SSRF_PAYLOADS["cloud_metadata"]

    @patch('requests.Session.get')
    def test_internal_ssrf_detection(self, mock_get):
        """Test internal SSRF detection"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = "root:x:0:0:root:/root:/bin/bash"
        mock_get.return_value = mock_resp

        tester = SSRFTester()
        result = tester._test_internal_ssrf(
            "https://target.com/api/fetch?url=test",
            "GET",
            "url",
            {},
            "http://127.0.0.1:80"
        )

        assert isinstance(result, TestResult)

    @patch('requests.Session.get')
    def test_cloud_metadata_detection(self, mock_get):
        """Test cloud metadata SSRF detection"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"AccessKeyId": "AKIA...", "SecretAccessKey": "..."}'
        mock_get.return_value = mock_resp

        tester = SSRFTester()
        result = tester._test_cloud_metadata(
            "https://target.com/api/fetch",
            "GET",
            "url",
            {},
            "http://169.254.169.254/latest/meta-data/"
        )

        assert isinstance(result, TestResult)

    @patch('requests.Session.post')
    def test_dns_callback_test(self, mock_post):
        """Test DNS callback SSRF test"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_post.return_value = mock_resp

        tester = SSRFTester(callback_server="test.interact.sh")
        result = tester._test_dns_callback(
            "https://target.com/api/webhook",
            "POST",
            "callback",
            {}
        )

        assert isinstance(result, TestResult)
        assert result.payload == "http://test.interact.sh"


# =============================================================================
# GRAPHQL TESTER TESTS
# =============================================================================

class TestGraphQLTester:
    """Test suite for GraphQLTester"""

    @patch('requests.Session.post')
    def test_introspection_enabled(self, mock_post):
        """Test GraphQL introspection detection"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": {"__schema": {"types": [{"name": "Query"}]}}}}'
        mock_post.return_value = mock_resp

        tester = GraphQLTester()
        result = tester._test_introspection("https://target.com/graphql")

        assert result.is_vulnerable is True
        assert result.confidence == "high"

    @patch('requests.post')
    def test_mutations_without_auth(self, mock_post):
        """Test mutations without authentication"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": {"updateUserRole": {"success": true}}}}'
        mock_post.return_value = mock_resp

        tester = GraphQLTester()
        result = tester._test_mutations_no_auth("https://target.com/graphql")

        assert isinstance(result, TestResult)

    @patch('requests.Session.post')
    def test_node_idor(self, mock_post):
        """Test GraphQL node() IDOR"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data": {"node": {"email": "victim@test.com"}}}}'
        mock_post.return_value = mock_resp

        tester = GraphQLTester()
        result = tester._test_node_idor("https://target.com/graphql")

        assert isinstance(result, TestResult)

    @patch('requests.Session.post')
    def test_query_batching(self, mock_post):
        """Test GraphQL query batching"""
        mock_resp = Mock()
        mock_resp.status_code = 200
        mock_resp.text = '[{"data": {}}, {"data": {}}, {"data": {}}]'
        mock_post.return_value = mock_resp

        tester = GraphQLTester()
        result = tester._test_query_batching("https://target.com/graphql")

        assert isinstance(result, TestResult)


# =============================================================================
# ACTIVE TESTING ORCHESTRATOR TESTS
# =============================================================================

class TestActiveTestingOrchestrator:
    """Test suite for ActiveTestingOrchestrator"""

    @patch('claude_bug_bounty.active_testing.IDORTester')
    @patch('claude_bug_bounty.active_testing.AuthBypassTester')
    @patch('claude_bug_bounty.active_testing.SSRFTester')
    @patch('claude_bug_bounty.active_testing.GraphQLTester')
    def test_orchestrator_initialization(self, mock_graphql, mock_ssrf, mock_auth, mock_idor):
        """Test orchestrator initializes all testers"""
        orchestrator = ActiveTestingOrchestrator(
            attacker_token="attacker",
            victim_token="victim",
            callback_server="callback.interact.sh"
        )

        assert orchestrator.attacker_token == "attacker"
        assert orchestrator.victim_token == "victim"
        assert orchestrator.callback_server == "callback.interact.sh"

    @patch('claude_bug_bounty.active_testing.IDORTester')
    def test_test_target_with_idor(self, mock_idor_class, sample_target_config):
        """Test target testing with IDOR"""
        mock_idor = Mock()
        mock_idor.test_endpoint.return_value = [
            TestResult(
                vulnerability_type="IDOR",
                target_url="https://target.com/api/users/123",
                is_vulnerable=True,
                confidence="high",
                ab_signal={"found_a": "IDOR found"}
            )
        ]
        mock_idor_class.return_value = mock_idor

        orchestrator = ActiveTestingOrchestrator()
        orchestrator.idor_tester = mock_idor

        # Patch other testers to avoid execution
        orchestrator.auth_tester = Mock()
        orchestrator.auth_tester.test_endpoint.return_value = []
        orchestrator.ssrf_tester = Mock()
        orchestrator.ssrf_tester.test_endpoint.return_value = []
        orchestrator.graphql_tester = Mock()
        orchestrator.graphql_tester.test_endpoint.return_value = []

        results = orchestrator.test_target(sample_target_config)

        assert results["phase"] == "phase3_active_testing"
        assert results["target"] == "https://target.com"
        assert len(results["findings"]) > 0
        assert results["test_summary"]["vulnerabilities_found"] > 0

    def test_serialize_result(self):
        """Test result serialization"""
        orchestrator = ActiveTestingOrchestrator()
        result = TestResult(
            vulnerability_type="IDOR",
            target_url="https://test.com",
            is_vulnerable=True,
            confidence="high",
            evidence={"status_code": 200},
            payload="id=123",
            ab_signal={"check_b": "test B"}
        )

        serialized = orchestrator._serialize_result(result)

        assert serialized["vulnerability_type"] == "IDOR"
        assert serialized["is_vulnerable"] is True
        assert serialized["confidence"] == "high"
        assert "ab_signal" in serialized


# =============================================================================
# INTEGRATION TESTS
# =============================================================================

class TestIntegration:
    """Integration tests combining multiple components"""

    @patch('requests.Session.get')
    def test_tech_detection_to_attack_plan(self, mock_get, mock_response):
        """Test full flow from tech detection to attack plan"""
        # Mock Django detection
        mock_resp = mock_response(
            status_code=200,
            text="django csrf",
            headers={'X-Csrftoken': 'abc'}
        )
        mock_get.return_value = mock_resp

        # Detect tech
        detector = TechStackDetector()
        tech_result = detector.detect_stack("https://target.com")

        # Generate recommendations
        enhanced_result = detector._generate_recommendations(tech_result)

        # Generate attack plan
        attack_plan = detector.generate_attack_plan(enhanced_result)

        # Verify attack plan has test phases
        assert len(attack_plan["test_phases"]) > 0
        assert attack_plan["target"] == "https://target.com"

    def test_result_serialization_roundtrip(self):
        """Test TestResult serialization and deserialization"""
        original = TestResult(
            vulnerability_type="IDOR",
            target_url="https://test.com",
            is_vulnerable=True,
            confidence="high",
            evidence={"status_code": 200, "data": "sensitive"},
            payload="id=456",
            http_request="GET /api/resource?id=456 HTTP/1.1",
            http_response="HTTP/1.1 200 OK",
            remediation="Add authorization checks",
            ab_signal={"found_a": "IDOR", "check_b": "Test B"}
        )

        # Serialize
        serialized = json.dumps({
            "vulnerability_type": original.vulnerability_type,
            "target_url": original.target_url,
            "is_vulnerable": original.is_vulnerable,
            "confidence": original.confidence,
            "evidence": original.evidence,
            "payload": original.payload,
            "ab_signal": original.ab_signal
        })

        # Deserialize
        data = json.loads(serialized)

        assert data["vulnerability_type"] == "IDOR"
        assert data["is_vulnerable"] is True
        assert data["ab_signal"]["check_b"] == "Test B"


# =============================================================================
# EDGE CASE TESTS
# =============================================================================

class TestEdgeCases:
    """Test edge cases and error handling"""

    def test_empty_target_config(self):
        """Test orchestrator with empty target config"""
        orchestrator = ActiveTestingOrchestrator()
        results = orchestrator.test_target({})

        assert results["phase"] == "phase3_active_testing"
        assert results["test_summary"]["total_tests"] == 0

    def test_target_config_no_vuln_classes(self):
        """Test with target config but no vuln classes"""
        orchestrator = ActiveTestingOrchestrator()
        config = {"target_url": "https://test.com", "vuln_classes": []}
        results = orchestrator.test_target(config)

        assert results["target"] == "https://test.com"

    @patch('requests.Session.get')
    def test_tech_detection_timeout(self, mock_get):
        """Test tech detection handles timeout"""
        from requests.exceptions import Timeout
        mock_get.side_effect = Timeout("Connection timed out")

        detector = TechStackDetector(timeout=1)
        result = detector.detect_stack("https://slow-target.com")

        assert "error" in result.tech_fingerprints

    def test_idor_tester_with_invalid_id(self):
        """Test IDOR tester with non-numeric ID"""
        tester = IDORTester()
        result = tester._test_encoded_id(
            "https://target.com/api/resource?id=not-a-number",
            "GET"
        )

        assert isinstance(result, TestResult)

    def test_ssrf_empty_callback(self):
        """Test SSRF tester without callback server"""
        tester = SSRFTester(callback_server=None)
        result = tester._test_dns_callback(
            "https://target.com/api/fetch",
            "GET",
            "url",
            {}
        )

        assert isinstance(result, TestResult)
        # Should still attempt test


# =============================================================================
# RUN TESTS
# =============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
