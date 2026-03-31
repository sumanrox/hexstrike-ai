#!/usr/bin/env python3
"""
Pytest configuration and shared fixtures for HexStrike AI tests.

This module provides:
- Shared fixtures for all test modules
- Mock configurations for external dependencies
- Test utilities and helpers
- Fault injection capabilities for resilience testing
"""

import pytest
import os
import sys
import tempfile
import shutil
import json
import time
import random
import string
from unittest.mock import Mock, MagicMock, patch
from typing import Dict, Any, List, Optional
from dataclasses import dataclass

# Ensure imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'claude-bug-bounty'
))


# =============================================================================
# FIXTURES - Temporary Directories and Files
# =============================================================================

@pytest.fixture(scope="function")
def temp_dir():
    """Create a temporary directory for test isolation"""
    temp_path = tempfile.mkdtemp(prefix="hexstrike_test_")
    yield temp_path
    shutil.rmtree(temp_path, ignore_errors=True)


@pytest.fixture(scope="function")
def temp_recon_dir(temp_dir):
    """Create a recon output directory structure"""
    recon_path = os.path.join(temp_dir, "recon", "example.com")
    os.makedirs(recon_path, exist_ok=True)
    return recon_path


@pytest.fixture(scope="function")
def temp_findings_dir(temp_dir):
    """Create a findings output directory"""
    findings_path = os.path.join(temp_dir, "findings")
    os.makedirs(findings_path, exist_ok=True)
    return findings_path


# =============================================================================
# FIXTURES - Mock HTTP Responses
# =============================================================================

@pytest.fixture
def mock_http_response():
    """Factory for creating mock HTTP responses"""
    def _create_response(
        status_code: int = 200,
        text: str = "",
        headers: Dict[str, str] = None,
        cookies: Dict[str, str] = None,
        json_data: Dict = None,
        raise_exception: Exception = None
    ):
        if raise_exception:
            raise raise_exception

        response = Mock()
        response.status_code = status_code
        response.text = text
        response.headers = headers or {}
        response.cookies = cookies or {}

        def json_method():
            if json_data:
                return json_data
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {}

        response.json = json_method
        return response

    return _create_response


@pytest.fixture
def django_response(mock_http_response):
    """Mock Django application response"""
    return mock_http_response(
        status_code=200,
        text="<html><head><title>Django Admin</title></head></html>",
        headers={
            'X-Csrftoken': 'abc123def456',
            'X-Frame-Options': 'DENY',
            'Content-Type': 'text/html'
        },
        cookies={'csrftoken': 'abc123', 'sessionid': 'xyz789'}
    )


@pytest.fixture
def flask_response(mock_http_response):
    """Mock Flask application response"""
    return mock_http_response(
        status_code=200,
        text="Powered by Flask and Jinja2",
        headers={
            'Server': 'Werkzeug/2.0.1',
            'X-Powered-By': 'Flask'
        }
    )


@pytest.fixture
def express_response(mock_http_response):
    """Mock Express.js application response"""
    return mock_http_response(
        status_code=200,
        text="Node.js Express application",
        headers={
            'X-Powered-By': 'Express'
        },
        cookies={'connect.sid': 's:abc123'}
    )


@pytest.fixture
def graphql_response(mock_http_response):
    """Mock GraphQL endpoint response"""
    return mock_http_response(
        status_code=200,
        json_data={
            "data": {
                "__schema": {
                    "types": [{"name": "Query"}, {"name": "Mutation"}, {"name": "User"}]
                }
            }
        },
        headers={'Content-Type': 'application/json'}
    )


@pytest.fixture
def idor_vulnerable_response(mock_http_response):
    """Mock response indicating IDOR vulnerability"""
    return mock_http_response(
        status_code=200,
        json_data={
            "id": 123,
            "username": "victim_user",
            "email": "victim@example.com",
            "ssn": "123-45-6789",
            "api_key": "sk_live_123456789"
        },
        headers={'Content-Type': 'application/json'}
    )


@pytest.fixture
def unauthorized_response(mock_http_response):
    """Mock 401 Unauthorized response"""
    return mock_http_response(
        status_code=401,
        text='{"error": "Unauthorized"}',
        headers={'Content-Type': 'application/json'}
    )


@pytest.fixture
def not_found_response(mock_http_response):
    """Mock 404 Not Found response"""
    return mock_http_response(
        status_code=404,
        text='{"error": "Not Found"}'
    )


@pytest.fixture
def rate_limited_response(mock_http_response):
    """Mock 429 Rate Limited response"""
    return mock_http_response(
        status_code=429,
        text='{"error": "Rate limited"}',
        headers={'Retry-After': '60'}
    )


# =============================================================================
# FIXTURES - Network Failure Scenarios
# =============================================================================

@pytest.fixture
def network_timeout_exception():
    """Network timeout exception"""
    from requests.exceptions import Timeout
    return Timeout("Request timed out after 30 seconds")


@pytest.fixture
def connection_error_exception():
    """Connection error exception"""
    from requests.exceptions import ConnectionError
    return ConnectionError("Failed to establish connection")


@pytest.fixture
def ssl_error_exception():
    """SSL verification error"""
    from requests.exceptions import SSLError
    return SSLError("SSL certificate verification failed")


@pytest.fixture
def dns_resolution_exception():
    """DNS resolution failure"""
    from requests.exceptions import ConnectionError
    return ConnectionError("Name or service not known")


# =============================================================================
# FIXTURES - Sample Data
# =============================================================================

@pytest.fixture
def sample_subdomains():
    """Sample subdomain list"""
    return [
        "www.example.com",
        "api.example.com",
        "admin.example.com",
        "dev.example.com",
        "staging.example.com",
        "cdn.example.com",
        "mail.example.com",
        "ftp.example.com"
    ]


@pytest.fixture
def sample_live_hosts():
    """Sample live host discovery results"""
    return [
        {
            "url": "https://www.example.com",
            "status_code": 200,
            "title": "Example Corp - Home",
            "webserver": "nginx",
            "tech": ["nginx", "php", "jquery"],
            "content_type": "text/html"
        },
        {
            "url": "https://api.example.com",
            "status_code": 200,
            "title": "API Documentation",
            "webserver": "nginx",
            "tech": ["nginx", "express", "nodejs"],
            "content_type": "application/json"
        },
        {
            "url": "https://admin.example.com",
            "status_code": 403,
            "title": "403 Forbidden",
            "webserver": "apache",
            "tech": ["apache", "php"],
            "content_type": "text/html"
        }
    ]


@pytest.fixture
def sample_endpoints():
    """Sample discovered endpoints"""
    return [
        {"url": "https://api.example.com/users", "source": "crawled", "type": "endpoint"},
        {"url": "https://api.example.com/orders", "source": "crawled", "type": "endpoint"},
        {"url": "https://api.example.com/admin", "source": "gau", "type": "endpoint"},
        {"url": "https://api.example.com/static/app.js", "source": "crawled", "type": "js_file"},
        {"url": "https://api.example.com/api/v1/graphql", "source": "gau", "type": "graphql"}
    ]


@pytest.fixture
def sample_target_config():
    """Sample target configuration for active testing"""
    return {
        "target_url": "https://target.com",
        "endpoints": [
            "https://target.com/api/users/123",
            "https://target.com/api/orders/456",
            "https://target.com/api/admin/config"
        ],
        "protected_endpoints": [
            "https://target.com/api/admin/users",
            "https://target.com/api/admin/settings"
        ],
        "url_params": [
            {"url": "https://target.com/api/fetch", "method": "GET", "param": "url"},
            {"url": "https://target.com/api/webhook", "method": "POST", "param": "callback"}
        ],
        "graphql_endpoints": [
            "https://target.com/graphql"
        ],
        "vuln_classes": ["idor", "ssrf", "graphql", "auth_bypass"],
        "attacker_token": "attacker_jwt_token_123",
        "victim_token": "victim_jwt_token_456",
        "victim_user_id": "789"
    }


@pytest.fixture
def sample_finding():
    """Sample security finding"""
    return {
        "id": "finding-001",
        "title": "IDOR in User Profile Endpoint",
        "description": "The /api/users/{id} endpoint allows accessing any user's profile",
        "vuln_type": "IDOR",
        "impact": "Can view sensitive user data including email and API keys",
        "cvss_score": 6.5,
        "affected_asset": "https://api.example.com/users",
        "proof_url": "https://api.example.com/users/456",
        "http_request": "GET /api/users/456 HTTP/1.1\nHost: api.example.com\nAuthorization: Bearer attacker_token",
        "http_response": "HTTP/1.1 200 OK\n{\"id\": 456, \"email\": \"victim@example.com\", \"api_key\": \"secret123\"}",
        "platform": "HackerOne"
    }


# =============================================================================
# FIXTURES - Mock Tool Executions
# =============================================================================

@pytest.fixture
def mock_tool_executor():
    """Factory for creating mock tool executors"""
    def _create_executor(return_code: int = 0, stdout: str = "", stderr: str = ""):
        def executor(*args, **kwargs):
            return {
                "success": return_code == 0,
                "returncode": return_code,
                "stdout": stdout,
                "stderr": stderr,
                "command": " ".join(args[0]) if args else ""
            }
        return executor
    return _create_executor


@pytest.fixture
def mock_execute_command_success():
    """Mock successful command execution"""
    def executor(*args, **kwargs):
        return {
            "success": True,
            "returncode": 0,
            "stdout": "Command executed successfully",
            "stderr": "",
            "command": args[0] if args else ""
        }
    return executor


@pytest.fixture
def mock_execute_command_failure():
    """Mock failed command execution"""
    def executor(*args, **kwargs):
        return {
            "success": False,
            "returncode": 1,
            "stdout": "",
            "stderr": "Command failed: tool not found",
            "command": args[0] if args else ""
        }
    return executor


@pytest.fixture
def mock_execute_command_timeout():
    """Mock timeout command execution"""
    def executor(*args, **kwargs):
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": "Command timed out after 300 seconds",
            "timed_out": True
        }
    return executor


# =============================================================================
# FIXTURES - Fault Injection
# =============================================================================

@pytest.fixture
def file_system_failure():
    """Simulate file system failures"""
    class FileSystemFailure:
        @staticmethod
        def permission_error(*args, **kwargs):
            raise PermissionError("Permission denied: cannot write to file")

        @staticmethod
        def io_error(*args, **kwargs):
            raise IOError("I/O operation failed")

        @staticmethod
        def disk_full(*args, **kwargs):
            raise OSError("No space left on device")

    return FileSystemFailure()


@pytest.fixture
def memory_pressure():
    """Simulate memory pressure scenarios"""
    class MemoryPressure:
        @staticmethod
        def memory_error(*args, **kwargs):
            raise MemoryError("Unable to allocate memory")

        @staticmethod
        def large_response():
            # Return 100MB of data
            return "A" * (100 * 1024 * 1024)

    return MemoryPressure()


# =============================================================================
# FIXTURES - Test Configuration
# =============================================================================

@pytest.fixture(scope="session")
def test_config():
    """Global test configuration"""
    return {
        "timeouts": {
            "short": 1,
            "medium": 5,
            "long": 30
        },
        "retries": 3,
        "retry_delay": 0.1,
        "max_concurrent_requests": 10,
        "log_level": "DEBUG"
    }


# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def generate_random_string(length: int = 10) -> str:
    """Generate random string for test data"""
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))


def generate_random_domain() -> str:
    """Generate random domain name"""
    tlds = ['.com', '.net', '.org', '.io', '.dev']
    return f"{generate_random_string(8).lower()}{random.choice(tlds)}"


def create_mock_file(path: str, content: str = ""):
    """Create mock file with content"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(content)


# =============================================================================
# PYTEST HOOKS
# =============================================================================

def pytest_configure(config):
    """Configure pytest with custom markers"""
    config.addinivalue_line("markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')")
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "security: marks tests as security-related tests")
    config.addinivalue_line("markers", "fault_tolerance: marks fault tolerance tests")
    config.addinivalue_line("markers", "network: marks tests that require network")


def pytest_collection_modifyitems(config, items):
    """Modify test collection"""
    for item in items:
        # Add markers based on test name patterns
        if "test_security" in item.nodeid:
            item.add_marker(pytest.mark.security)
        if "test_fault_tolerance" in item.nodeid:
            item.add_marker(pytest.mark.fault_tolerance)
        if "integration" in item.nodeid:
            item.add_marker(pytest.mark.integration)
