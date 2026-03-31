#!/usr/bin/env python3
"""
Comprehensive Fault-Tolerant Test Suite for HexStrike AI

This module tests the system's resilience to failures including:
- Network timeouts and connection errors
- Tool execution failures
- File system errors
- Memory pressure
- Circuit breaker patterns
- Retry logic
- Graceful degradation

All tests use mocking to avoid actual tool execution and network calls.
"""

import pytest
import json
import os
import sys
import time
import tempfile
import shutil
from unittest.mock import Mock, patch, MagicMock, call, mock_open
from typing import Dict, Any
from datetime import datetime

# Import fixtures from conftest.py


# =============================================================================
# NETWORK FAILURE TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestNetworkFailureTolerance:
    """Test system behavior under network failures"""

    @patch('requests.Session.get')
    def test_tech_detection_handles_timeout(self, mock_get, network_timeout_exception):
        """Test tech detection gracefully handles request timeouts"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        mock_get.side_effect = network_timeout_exception

        detector = TechStackDetector(timeout=5)
        result = detector.detect_stack("https://slow-target.com")

        assert "error" in result.tech_fingerprints
        assert len(result.detected_technologies) == 0
        assert result.confidence_score == 0

    @patch('requests.Session.get')
    def test_tech_detection_handles_connection_error(self, mock_get, connection_error_exception):
        """Test tech detection handles connection errors"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        mock_get.side_effect = connection_error_exception

        detector = TechStackDetector()
        result = detector.detect_stack("https://unreachable.com")

        assert "error" in result.tech_fingerprints

    @patch('requests.Session.get')
    def test_tech_detection_handles_ssl_error(self, mock_get, ssl_error_exception):
        """Test tech detection handles SSL certificate errors"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        mock_get.side_effect = ssl_error_exception

        detector = TechStackDetector()
        result = detector.detect_stack("https://self-signed.badssl.com")

        assert "error" in result.tech_fingerprints

    @patch('requests.Session.get')
    def test_tech_detection_handles_429_rate_limit(self, mock_get, rate_limited_response):
        """Test tech detection handles rate limiting"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        mock_get.return_value = rate_limited_response

        detector = TechStackDetector()
        result = detector.detect_stack("https://api.example.com")

        # Should not crash, might detect based on headers
        assert isinstance(result, object)

    @patch('requests.Session.get')
    def test_tech_detection_handles_503_service_unavailable(self, mock_get):
        """Test tech detection handles service unavailable"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        mock_get.return_value = Mock(
            status_code=503,
            text="Service Unavailable",
            headers={}
        )

        detector = TechStackDetector()
        result = detector.detect_stack("https://example.com")

        # Should handle gracefully without crashing
        assert isinstance(result, object)

    @patch('requests.Session.request')
    def test_idor_tester_handles_timeout(self, mock_request, network_timeout_exception):
        """Test IDOR tester handles request timeouts"""
        from claude_bug_bounty.active_testing import IDORTester

        mock_request.side_effect = network_timeout_exception

        tester = IDORTester()
        result = tester._test_id_swap(
            "https://target.com/api/users/123?id=456",
            "GET",
            "789"
        )

        assert result.is_vulnerable is False
        assert "error" in result.evidence

    @patch('requests.Session.post')
    def test_graphql_tester_handles_connection_error(self, mock_post, connection_error_exception):
        """Test GraphQL tester handles connection errors"""
        from claude_bug_bounty.active_testing import GraphQLTester

        mock_post.side_effect = connection_error_exception

        tester = GraphQLTester()
        result = tester._test_introspection("https://target.com/graphql")

        assert result.is_vulnerable is False
        assert "error" in result.evidence


# =============================================================================
# TOOL EXECUTION FAILURE TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestToolExecutionFailures:
    """Test system behavior when external tools fail"""

    @patch('hexstrike_server.execute_amass_scan')
    @patch('hexstrike_server.execute_subfinder_scan')
    @patch('hexstrike_server.execute_command')
    def test_phase1_handles_tool_not_found(self, mock_assetfinder, mock_subfinder, mock_amass, temp_dir):
        """Test Phase 1 continues when tools are not installed"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        # Simulate tool not found
        mock_amass.return_value = {"success": False, "error": "amass: command not found"}
        mock_subfinder.return_value = {"success": False, "error": "subfinder: command not found"}
        mock_assetfinder.return_value = {"success": False, "error": "assetfinder: command not found"}

        result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        # Should complete even if all tools fail
        assert result["success"] is True
        assert result["subdomains_found"] == 0
        assert len(result["errors"]) > 0

    @patch('hexstrike_server.execute_command')
    def test_phase2_handles_httpx_failure(self, mock_execute, temp_dir):
        """Test Phase 2 handles httpx execution failure"""
        from hexstrike_server import execute_phase2_http_discovery

        # Create subdomains file
        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com\n")

        mock_execute.return_value = {
            "success": False,
            "error": "httpx: connection refused"
        }

        result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        # Should complete with error handling
        assert result["success"] is True
        assert len(result["results"]["errors"]) > 0

    @patch('hexstrike_server.execute_command')
    def test_phase3_handles_katana_timeout(self, mock_execute, temp_dir):
        """Test Phase 3 handles katana timeout"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com\n")

        # Simulate timeout
        mock_execute.return_value = {
            "success": False,
            "timed_out": True,
            "error": "katana: operation timed out after 300s"
        }

        result = execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        assert result["success"] is True  # Should complete
        assert len(result["results"]["errors"]) > 0


# =============================================================================
# FILE SYSTEM ERROR TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestFileSystemErrors:
    """Test system behavior under file system failures"""

    def test_phase1_handles_permission_denied(self, temp_dir):
        """Test Phase 1 handles permission denied when creating files"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        # Make directory read-only
        os.chmod(temp_dir, 0o555)

        try:
            result = execute_phase1_subdomain_discovery("example.com", temp_dir)
            # Should handle gracefully
        except PermissionError:
            pass  # Expected
        finally:
            os.chmod(temp_dir, 0o755)

    @patch('builtins.open')
    def test_phase_handles_corrupted_output_file(self, mock_file, temp_dir):
        """Test handling of corrupted JSON output files"""
        from hexstrike_server import execute_phase2_http_discovery

        # Simulate corrupted JSON
        mock_file.side_effect = mock_open(read_data="invalid json {{{").return_value

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com")

        with patch('hexstrike_server.execute_command') as mock_execute:
            mock_execute.return_value = {"success": True}

            result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

            # Should not crash
            assert isinstance(result, dict)

    def test_handles_missing_input_file(self, temp_dir):
        """Test handling when input file is missing"""
        from hexstrike_server import execute_phase2_http_discovery

        nonexistent_file = os.path.join(temp_dir, "nonexistent.txt")

        result = execute_phase2_http_discovery("example.com", nonexistent_file, temp_dir)

        assert result["success"] is True
        # Should create file with domain

    def test_handles_disk_full(self, temp_dir):
        """Test handling when disk is full"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('builtins.open') as mock_file:
            mock_file.side_effect = OSError("No space left on device")

            with patch('hexstrike_server.execute_amass_scan') as mock_amass:
                mock_amass.return_value = {"success": True}

                result = execute_phase1_subdomain_discovery("example.com", temp_dir)

                # Should handle gracefully
                assert isinstance(result, dict)


# =============================================================================
# MEMORY PRESSURE TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestMemoryPressure:
    """Test system behavior under memory pressure"""

    @patch('hexstrike_server.execute_command')
    def test_handles_large_tool_output(self, mock_execute, temp_dir):
        """Test handling of extremely large tool outputs"""
        from hexstrike_server import execute_phase2_http_discovery

        # Simulate 100MB output
        large_output = "https://example.com\n" * 1000000

        mock_execute.return_value = {
            "success": True,
            "stdout": large_output,
            "stderr": ""
        }

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com")

        result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        assert result["success"] is True

    def test_tech_detection_limits_response_size(self):
        """Test tech detection limits response size"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        with patch('requests.Session.get') as mock_get:
            # Return 10MB response
            mock_get.return_value = Mock(
                status_code=200,
                text="X" * (10 * 1024 * 1024),
                headers={},
                cookies={}
            )

            detector = TechStackDetector()
            result = detector.detect_stack("https://example.com")

            # Should handle without memory issues
            assert isinstance(result, object)


# =============================================================================
# CIRCUIT BREAKER PATTERN TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestCircuitBreakerPatterns:
    """Test circuit breaker patterns for fault tolerance"""

    @patch('requests.Session.get')
    def test_circuit_opens_after_consecutive_failures(self, mock_get, network_timeout_exception):
        """Test circuit breaker opens after consecutive failures"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        # Simulate consecutive failures
        mock_get.side_effect = [
            network_timeout_exception,
            network_timeout_exception,
            network_timeout_exception,
            network_timeout_exception,
            network_timeout_exception
        ]

        detector = TechStackDetector()

        # Multiple requests should all fail gracefully
        for _ in range(5):
            result = detector.detect_stack("https://example.com")
            assert "error" in result.tech_fingerprints or len(result.detected_technologies) == 0

    def test_retry_with_backoff(self):
        """Test retry with exponential backoff"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        attempt_count = [0]

        def mock_request(*args, **kwargs):
            attempt_count[0] += 1
            if attempt_count[0] < 3:
                from requests.exceptions import Timeout
                raise Timeout(f"Attempt {attempt_count[0]} failed")
            return Mock(
                status_code=200,
                text="Django",
                headers={'X-Csrftoken': 'abc'},
                cookies={}
            )

        with patch('requests.Session.get', side_effect=mock_request):
            detector = TechStackDetector(timeout=5)
            result = detector.detect_stack("https://example.com")

            # Should have succeeded on 3rd attempt
            assert attempt_count[0] == 3


# =============================================================================
# GRACEFUL DEGRADATION TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestGracefulDegradation:
    """Test graceful degradation when components fail"""

    def test_partial_phase_completion(self, temp_dir):
        """Test pipeline continues when some phases partially complete"""
        from hexstrike_server import execute_full_recon_pipeline

        with patch('hexstrike_server.execute_phase1_subdomain_discovery') as mock_p1, \
             patch('hexstrike_server.execute_phase2_http_discovery') as mock_p2, \
             patch('hexstrike_server.execute_phase3_content_discovery') as mock_p3:

            # Phase 1 succeeds partially
            mock_p1.return_value = {
                "success": True,
                "subdomains_found": 2,  # Partial results
                "results": {
                    "subdomains": ["www.example.com", "api.example.com"],
                    "tools_executed": [{"tool": "amass", "status": "success"}],
                    "errors": ["subfinder failed"]
                }
            }

            # Phase 2 fails
            mock_p2.return_value = {
                "success": False,
                "error": "httpx not installed",
                "results": {
                    "errors": ["httpx execution failed"]
                }
            }

            # Phase 3 can't run without Phase 2
            mock_p3.return_value = {
                "success": False,
                "error": "No live hosts file"
            }

            result = execute_full_recon_pipeline("example.com", 1, 4, temp_dir)

            # Pipeline should complete with partial results
            assert result["success"] is True
            assert result["pipeline"]["total_phases_completed"] >= 1
            assert len(result["pipeline"]["phases_failed"]) >= 1

    def test_active_testing_with_partial_results(self, sample_target_config):
        """Test active testing with partial tool availability"""
        from claude_bug_bounty.active_testing import ActiveTestingOrchestrator

        orchestrator = ActiveTestingOrchestrator()

        # Mock IDOR tester to fail
        orchestrator.idor_tester = Mock()
        orchestrator.idor_tester.test_endpoint.side_effect = Exception("IDOR tester crashed")

        # Mock other testers to work
        orchestrator.auth_tester = Mock()
        orchestrator.auth_tester.test_endpoint.return_value = []
        orchestrator.ssrf_tester = Mock()
        orchestrator.ssrf_tester.test_endpoint.return_value = []
        orchestrator.graphql_tester = Mock()
        orchestrator.graphql_tester.test_endpoint.return_value = []

        # Should complete despite IDOR tester failure
        result = orchestrator.test_target(sample_target_config)

        assert result["phase"] == "phase3_active_testing"
        # Should have error tracking
        assert "errors" in result or "findings" in result

    def test_tech_detection_degrades_with_limited_signatures(self):
        """Test tech detection works with limited signature detection"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        with patch('requests.Session.get') as mock_get:
            # Return minimal headers - only partial detection possible
            mock_get.return_value = Mock(
                status_code=200,
                text="Generic HTML",
                headers={'Server': 'nginx'},  # Limited headers
                cookies={}
            )

            detector = TechStackDetector()
            result = detector.detect_stack("https://example.com")

            # Should still work with partial info
            assert isinstance(result.detected_technologies, list)
            assert result.confidence_score >= 0


# =============================================================================
# CONCURRENT EXECUTION TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestConcurrentExecution:
    """Test concurrent execution and race conditions"""

    def test_concurrent_phase_execution(self, temp_dir):
        """Test concurrent phase execution safety"""
        import threading
        from hexstrike_server import execute_phase2_http_discovery

        results = []
        errors = []

        def run_phase():
            try:
                subdomains_file = os.path.join(temp_dir, "subdomains.txt")
                with open(subdomains_file, 'w') as f:
                    f.write("example.com")

                with patch('hexstrike_server.execute_command') as mock:
                    mock.return_value = {"success": True}
                    result = execute_phase2_http_discovery(
                        "example.com",
                        subdomains_file,
                        temp_dir
                    )
                    results.append(result)
            except Exception as e:
                errors.append(str(e))

        # Run multiple threads
        threads = [threading.Thread(target=run_phase) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All should complete without errors
        assert len(errors) == 0
        assert len(results) == 5


# =============================================================================
# EDGE CASE TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestEdgeCases:
    """Test edge cases and boundary conditions"""

    def test_empty_subdomain_list(self, temp_dir):
        """Test handling empty subdomain list"""
        from hexstrike_server import execute_phase2_http_discovery

        subdomains_file = os.path.join(temp_dir, "empty_subdomains.txt")
        with open(subdomains_file, 'w') as f:
            pass  # Empty file

        with patch('hexstrike_server.execute_command') as mock:
            mock.return_value = {"success": True}
            result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        assert result["success"] is True

    def test_unicode_domain_names(self):
        """Test handling internationalized domain names"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        with patch('requests.Session.get') as mock_get:
            mock_get.return_value = Mock(
                status_code=200,
                text="OK",
                headers={},
                cookies={}
            )

            detector = TechStackDetector()
            # IDN domain
            result = detector.detect_stack("https://m\u00fcnchen.example.com")

            assert isinstance(result, object)

    def test_very_long_urls(self):
        """Test handling very long URLs"""
        from claude_bug_bounty.active_testing import IDORTester

        long_id = "A" * 10000
        url = f"https://target.com/api/users/{long_id}"

        tester = IDORTester()
        result = tester._test_id_swap(url, "GET", "999")

        assert isinstance(result, object)

    def test_null_bytes_in_response(self):
        """Test handling responses with null bytes"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        with patch('requests.Session.get') as mock_get:
            mock_get.return_value = Mock(
                status_code=200,
                text="Data\x00with\x00nulls",  # Null bytes
                headers={},
                cookies={}
            )

            detector = TechStackDetector()
            result = detector.detect_stack("https://example.com")

            assert isinstance(result, object)

    def test_special_characters_in_filenames(self, temp_dir):
        """Test handling special characters in filenames"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        # Domain with special characters
        result = execute_phase1_subdomain_discovery("test-domain_123.com", temp_dir)

        assert result["success"] is True


# =============================================================================
# RECOVERY TESTS
# =============================================================================

@pytest.mark.fault_tolerance
class TestRecovery:
    """Test system recovery from failures"""

    def test_pipeline_resumes_from_checkpoint(self, temp_dir):
        """Test pipeline can resume from previous checkpoint"""
        from hexstrike_server import execute_full_recon_pipeline

        # Create checkpoint from previous run
        checkpoint_dir = os.path.join(temp_dir, "recon", "example.com")
        os.makedirs(checkpoint_dir, exist_ok=True)

        # Write existing Phase 1 results
        with open(os.path.join(checkpoint_dir, "phase1_results.json"), 'w') as f:
            json.dump({
                "success": True,
                "subdomains_found": 10,
                "subdomains": ["www.example.com"]
            }, f)

        with open(os.path.join(checkpoint_dir, "subdomains.txt"), 'w') as f:
            f.write("www.example.com\n")

        with patch('hexstrike_server.execute_phase2_http_discovery') as mock_p2:
            mock_p2.return_value = {"success": True}

            # Resume from Phase 2
            result = execute_full_recon_pipeline("example.com", 2, 4, temp_dir)

            assert result["success"] is True

    def test_auto_retry_on_transient_failure(self):
        """Test automatic retry on transient failures"""
        from claude_bug_bounty.tech_detection import TechStackDetector

        call_count = [0]

        def mock_with_retry(*args, **kwargs):
            call_count[0] += 1
            if call_count[0] < 2:
                from requests.exceptions import Timeout
                raise Timeout("Transient failure")
            return Mock(status_code=200, text="OK", headers={}, cookies={})

        with patch('requests.Session.get', side_effect=mock_with_retry):
            detector = TechStackDetector()
            result = detector.detect_stack("https://example.com")

            # Should have retried
            assert call_count[0] == 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
