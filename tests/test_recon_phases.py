"""
Unit Tests for HexStrike Reconnaissance Phases (Phase 2 & 3)
Tests the recon pipeline API endpoints and phase execution methods.
"""

import pytest
import json
import os
import sys
import tempfile
import shutil
from unittest.mock import Mock, patch, MagicMock, call, mock_open
from datetime import datetime
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestPhaseExecution:
    """Test suite for Phase execution methods"""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for test outputs"""
        temp_path = tempfile.mkdtemp(prefix="hexstrike_phase_test_")
        yield temp_path
        shutil.rmtree(temp_path, ignore_errors=True)

    @pytest.fixture
    def mock_execute_command(self):
        """Mock execute_command function"""
        with patch('hexstrike_server.execute_command') as mock:
            mock.return_value = {"success": True, "stdout": "test output", "stderr": ""}
            yield mock

    @pytest.fixture
    def sample_subdomains(self):
        """Sample subdomain data"""
        return ["www.example.com", "api.example.com", "admin.example.com"]

    @pytest.fixture
    def sample_live_hosts(self):
        """Sample live host data"""
        return [
            {"url": "https://www.example.com", "status_code": 200, "tech": ["nginx", "php"]},
            {"url": "https://api.example.com", "status_code": 200, "tech": ["express", "nodejs"]}
        ]

    def setup_mock_files(self, temp_dir, subdomains=None, live_hosts=None):
        """Helper to create mock input files"""
        if subdomains:
            subdomains_path = os.path.join(temp_dir, "subdomains.txt")
            with open(subdomains_path, 'w') as f:
                f.write('\n'.join(subdomains))

        if live_hosts:
            live_hosts_path = os.path.join(temp_dir, "live_hosts.txt")
            with open(live_hosts_path, 'w') as f:
                for host in live_hosts:
                    f.write(f"{host['url']}\n")


class TestPhase1Execution(TestPhaseExecution):
    """Test Phase 1: Subdomain Discovery"""

    @patch('hexstrike_server.execute_amass_scan')
    @patch('hexstrike_server.execute_subfinder_scan')
    @patch('hexstrike_server.execute_command')
    def test_phase1_executes_all_tools(self, mock_assetfinder, mock_subfinder, mock_amass, temp_dir):
        """Test Phase 1 executes all subdomain enumeration tools"""
        # Setup mocks
        mock_amass.return_value = {"success": True}
        mock_subfinder.return_value = {"success": True}
        mock_assetfinder.return_value = {"success": True}

        # Import and execute
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('os.path.exists', return_value=True):
            with patch('builtins.open', mock_open(read_data="sub1.example.com\nsub2.example.com")):
                result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        assert result["success"] is True
        assert result["phase"] == "phase1"

    @patch('hexstrike_server.execute_amass_scan')
    def test_phase1_handles_tool_failure(self, mock_amass, temp_dir):
        """Test Phase 1 handles tool execution failures gracefully"""
        mock_amass.return_value = {"success": False, "error": "amass not found"}

        from hexstrike_server import execute_phase1_subdomain_discovery

        result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        # Should still complete even if tools fail
        assert result["success"] is True
        assert "results" in result

    def test_phase1_creates_output_files(self, temp_dir):
        """Test Phase 1 creates expected output files"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('hexstrike_server.execute_amass_scan') as mock_amass, \
             patch('hexstrike_server.execute_subfinder_scan') as mock_sub, \
             patch('hexstrike_server.execute_command') as mock_cmd:

            mock_amass.return_value = {"success": True}
            mock_sub.return_value = {"success": True}
            mock_cmd.return_value = {"success": True}

            result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        # Verify output files exist
        assert os.path.exists(os.path.join(temp_dir, "subdomains.txt"))
        assert os.path.exists(os.path.join(temp_dir, "phase1_results.json"))


class TestPhase2Execution(TestPhaseExecution):
    """Test Phase 2: HTTP Service Discovery"""

    @patch('hexstrike_server.execute_command')
    def test_phase2_reads_phase1_output(self, mock_execute, temp_dir, sample_subdomains):
        """Test Phase 2 reads subdomains from Phase 1 output"""
        # Create subdomains file
        self.setup_mock_files(temp_dir, subdomains=sample_subdomains)

        from hexstrike_server import execute_phase2_http_discovery

        # Mock httpx output
        mock_execute.return_value = {"success": True, "stdout": "200 https://www.example.com"}

        result = execute_phase2_http_discovery("example.com",
                                               os.path.join(temp_dir, "subdomains.txt"),
                                               temp_dir)

        assert result["success"] is True
        assert result["phase"] == "phase2"

    @patch('hexstrike_server.execute_command')
    def test_phase2_executes_httpx(self, mock_execute, temp_dir):
        """Test Phase 2 executes httpx tool"""
        from hexstrike_server import execute_phase2_http_discovery

        # Create minimal subdomains file
        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com\n")

        mock_execute.return_value = {"success": True}

        execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        # Verify httpx was called
        calls = mock_execute.call_args_list
        assert any('httpx' in str(call) for call in calls)

    @patch('hexstrike_server.execute_command')
    def test_phase2_executes_nuclei(self, mock_execute, temp_dir):
        """Test Phase 2 executes nuclei for tech detection"""
        from hexstrike_server import execute_phase2_http_discovery

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com\n")

        mock_execute.return_value = {"success": True}

        execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        # Verify nuclei was called
        calls = mock_execute.call_args_list
        assert any('nuclei' in str(call) for call in calls)

    def test_phase2_creates_live_hosts_file(self, temp_dir, sample_live_hosts):
        """Test Phase 2 creates live_hosts.txt output"""
        from hexstrike_server import execute_phase2_http_discovery

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com\n")

        # Mock httpx JSON output
        httpx_output = '{"url": "https://example.com", "status_code": 200, "tech": ["nginx"]}\n'

        with patch('hexstrike_server.execute_command') as mock_execute:
            mock_execute.return_value = {"success": True}

            with patch('builtins.open', mock_open(read_data=httpx_output)):
                result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        # Verify output files exist
        assert os.path.exists(os.path.join(temp_dir, "live_hosts.txt"))
        assert os.path.exists(os.path.join(temp_dir, "technologies.json"))

    def test_phase2_handles_missing_input(self, temp_dir):
        """Test Phase 2 handles missing Phase 1 input"""
        from hexstrike_server import execute_phase2_http_discovery

        # Don't create subdomains file - test with missing input
        result = execute_phase2_http_discovery("example.com",
                                               os.path.join(temp_dir, "nonexistent.txt"),
                                               temp_dir)

        assert result["success"] is True
        # Should fall back to using domain directly


class TestPhase3Execution(TestPhaseExecution):
    """Test Phase 3: Content Discovery"""

    @patch('hexstrike_server.execute_command')
    def test_phase3_reads_phase2_output(self, mock_execute, temp_dir):
        """Test Phase 3 reads live hosts from Phase 2 output"""
        from hexstrike_server import execute_phase3_content_discovery

        # Create live hosts file
        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://www.example.com\n")
            f.write("https://api.example.com\n")

        mock_execute.return_value = {"success": True}

        result = execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        assert result["success"] is True
        assert result["phase"] == "phase3"

    @patch('hexstrike_server.execute_command')
    def test_phase3_executes_katana(self, mock_execute, temp_dir):
        """Test Phase 3 executes katana crawler"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com\n")

        mock_execute.return_value = {"success": True}

        execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        # Verify katana was called
        calls = mock_execute.call_args_list
        assert any('katana' in str(call) for call in calls)

    @patch('hexstrike_server.execute_command')
    def test_phase3_executes_gau(self, mock_execute, temp_dir):
        """Test Phase 3 executes gau for historical URLs"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com\n")

        mock_execute.return_value = {"success": True}

        execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        # Verify gau was called
        calls = mock_execute.call_args_list
        assert any('gau' in str(call) for call in calls)

    @patch('hexstrike_server.execute_command')
    def test_phase3_executes_waybackurls(self, mock_execute, temp_dir):
        """Test Phase 3 executes waybackurls"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com\n")

        mock_execute.return_value = {"success": True}

        execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        # Verify waybackurls was called
        calls = mock_execute.call_args_list
        assert any('waybackurls' in str(call) for call in calls)

    def test_phase3_extracts_js_files(self, temp_dir):
        """Test Phase 3 extracts JavaScript files from endpoints"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com\n")

        # Mock katana output with JS files
        katana_output = "https://example.com/app.js\nhttps://example.com/script.js\n"

        with patch('hexstrike_server.execute_command') as mock_execute:
            mock_execute.return_value = {"success": True}

            with patch('builtins.open', mock_open(read_data=katana_output)):
                result = execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        # Verify results contain JS files
        assert os.path.exists(os.path.join(temp_dir, "js_files.txt"))

    def test_phase3_handles_no_live_hosts(self, temp_dir):
        """Test Phase 3 handles missing Phase 2 input"""
        from hexstrike_server import execute_phase3_content_discovery

        result = execute_phase3_content_discovery("example.com",
                                                  os.path.join(temp_dir, "nonexistent.txt"),
                                                  temp_dir)

        assert result["success"] is False
        assert "error" in result


class TestPhase4Execution(TestPhaseExecution):
    """Test Phase 4: Parameter Discovery"""

    @patch('hexstrike_server.execute_paramspider_scan')
    @patch('hexstrike_server.execute_arjun_scan')
    def test_phase4_executes_parameter_tools(self, mock_arjun, mock_paramspider, temp_dir):
        """Test Phase 4 executes parameter discovery tools"""
        from hexstrike_server import execute_phase4_parameter_discovery

        mock_paramspider.return_value = {"success": True}
        mock_arjun.return_value = {"success": True}

        result = execute_phase4_parameter_discovery("example.com", temp_dir)

        assert result["success"] is True
        assert result["phase"] == "phase4"


class TestPhaseChaining(TestPhaseExecution):
    """Test full pipeline with phase chaining"""

    @patch('hexstrike_server.execute_phase1_subdomain_discovery')
    @patch('hexstrike_server.execute_phase2_http_discovery')
    @patch('hexstrike_server.execute_phase3_content_discovery')
    @patch('hexstrike_server.execute_phase4_parameter_discovery')
    def test_full_pipeline_executes_all_phases(self, mock_p4, mock_p3, mock_p2, mock_p1, temp_dir):
        """Test full pipeline executes Phases 1-4"""
        from hexstrike_server import execute_full_recon_pipeline

        # Setup mocks
        mock_p1.return_value = {"success": True, "subdomains_found": 5}
        mock_p2.return_value = {"success": True, "results": {"live_hosts": [{"url": "https://test.com"}]}}
        mock_p3.return_value = {"success": True, "results": {"endpoints": ["https://test.com/api"]}}
        mock_p4.return_value = {"success": True}

        result = execute_full_recon_pipeline("example.com", 1, 4, temp_dir)

        assert result["success"] is True
        assert "pipeline" in result
        assert mock_p1.called
        assert mock_p2.called
        assert mock_p3.called
        assert mock_p4.called

    @patch('hexstrike_server.execute_phase2_http_discovery')
    @patch('hexstrike_server.execute_phase3_content_discovery')
    def test_pipeline_skips_phases_before_start(self, mock_p3, mock_p2, temp_dir):
        """Test pipeline skips phases before start_phase"""
        from hexstrike_server import execute_full_recon_pipeline

        mock_p2.return_value = {"success": True}
        mock_p3.return_value = {"success": True}

        # Start from phase 2
        result = execute_full_recon_pipeline("example.com", 2, 3, temp_dir)

        assert result["success"] is True
        assert mock_p2.called
        assert mock_p3.called

    def test_pipeline_creates_output_directory(self, temp_dir):
        """Test pipeline creates output directory structure"""
        from hexstrike_server import execute_full_recon_pipeline

        with patch('hexstrike_server.execute_phase1_subdomain_discovery') as mock_p1:
            mock_p1.return_value = {"success": True}

            output_dir = os.path.join(temp_dir, "recon_output")
            execute_full_recon_pipeline("example.com", 1, 1, output_dir)

        assert os.path.exists(output_dir)


class TestReconAPIEndpoints:
    """Test Flask API endpoints for recon"""

    @pytest.fixture
    def client(self):
        """Create Flask test client"""
        from hexstrike_server import app
        app.config['TESTING'] = True
        with app.test_client() as client:
            yield client

    @patch('hexstrike_server.execute_full_recon_pipeline')
    def test_api_full_pipeline_post(self, mock_pipeline, client):
        """Test POST /api/recon/pipeline endpoint"""
        mock_pipeline.return_value = {
            "success": True,
            "pipeline": {"phases_completed": [1, 2, 3, 4]}
        }

        response = client.post('/api/recon/pipeline',
                               data=json.dumps({"domain": "example.com"}),
                               content_type='application/json')

        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["success"] is True

    def test_api_full_pipeline_missing_domain(self, client):
        """Test pipeline endpoint requires domain"""
        response = client.post('/api/recon/pipeline',
                               data=json.dumps({}),
                               content_type='application/json')

        assert response.status_code == 400

    @patch('hexstrike_server.execute_phase2_http_discovery')
    def test_api_specific_phase_post(self, mock_phase, client):
        """Test POST /api/recon/phase/<id> endpoint"""
        mock_phase.return_value = {"success": True, "phase": "phase2"}

        response = client.post('/api/recon/phase/2',
                               data=json.dumps({
                                   "domain": "example.com",
                                   "subdomains_file": "recon/example.com/subdomains.txt"
                               }),
                               content_type='application/json')

        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["success"] is True

    def test_api_specific_phase_invalid_id(self, client):
        """Test phase endpoint with invalid phase ID"""
        response = client.post('/api/recon/phase/99',
                               data=json.dumps({"domain": "example.com"}),
                               content_type='application/json')

        assert response.status_code == 400

    def test_api_get_recon_status_not_found(self, client):
        """Test GET /api/recon/status/<domain> with no data"""
        with patch('os.path.exists', return_value=False):
            response = client.get('/api/recon/status/nonexistent.com')

        assert response.status_code == 404


class TestPhaseResultsStructure:
    """Test structure and content of phase results"""

    def test_phase1_result_structure(self, temp_dir):
        """Test Phase 1 result has expected structure"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('hexstrike_server.execute_amass_scan') as mock_amass:
            mock_amass.return_value = {"success": True}

            with patch('builtins.open', mock_open(read_data="sub1\nsub2")):
                result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        assert "success" in result
        assert "phase" in result
        assert "subdomains_found" in result
        assert "results" in result

    def test_phase2_result_structure(self, temp_dir):
        """Test Phase 2 result has expected structure"""
        from hexstrike_server import execute_phase2_http_discovery

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com")

        with patch('hexstrike_server.execute_command') as mock:
            mock.return_value = {"success": True}

            result = execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        assert "success" in result
        assert "phase" in result
        assert "results" in result
        assert "output_files" in result

    def test_phase3_result_structure(self, temp_dir):
        """Test Phase 3 result has expected structure"""
        from hexstrike_server import execute_phase3_content_discovery

        live_hosts_file = os.path.join(temp_dir, "live_hosts.txt")
        with open(live_hosts_file, 'w') as f:
            f.write("https://example.com")

        with patch('hexstrike_server.execute_command') as mock:
            mock.return_value = {"success": True}

            result = execute_phase3_content_discovery("example.com", live_hosts_file, temp_dir)

        assert "success" in result
        assert "phase" in result
        assert "results" in result
        assert "output_files" in result


class TestErrorHandling:
    """Test error handling in phases"""

    def test_phase_handles_tool_not_found(self, temp_dir):
        """Test phase handles missing tools gracefully"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('hexstrike_server.execute_amass_scan') as mock:
            mock.return_value = {"success": False, "error": "amass: command not found"}

            result = execute_phase1_subdomain_discovery("example.com", temp_dir)

        # Should complete even if tools fail
        assert result["success"] is True

    def test_phase_handles_file_permission_error(self, temp_dir):
        """Test phase handles file permission errors"""
        from hexstrike_server import execute_phase2_http_discovery

        with patch('os.makedirs') as mock_makedirs:
            mock_makedirs.side_effect = PermissionError("Permission denied")

            result = execute_phase2_http_discovery("example.com", None, temp_dir)

        # Should handle gracefully
        assert "error" in str(result) or result.get("success") is False


class TestOutputFileValidation:
    """Test output file content and format"""

    def test_subdomains_txt_format(self, temp_dir):
        """Test subdomains.txt contains valid format"""
        from hexstrike_server import execute_phase1_subdomain_discovery

        with patch('hexstrike_server.execute_amass_scan') as mock_amass, \
             patch('hexstrike_server.execute_subfinder_scan') as mock_sub, \
             patch('hexstrike_server.execute_command') as mock_cmd:

            mock_amass.return_value = {"success": True}
            mock_sub.return_value = {"success": True}
            mock_cmd.return_value = {"success": True}

            with patch('builtins.open', mock_open(read_data="sub1.example.com\nsub2.example.com")):
                execute_phase1_subdomain_discovery("example.com", temp_dir)

        # Read created file
        subdomains_path = os.path.join(temp_dir, "subdomains.txt")
        if os.path.exists(subdomains_path):
            with open(subdomains_path) as f:
                lines = f.readlines()
            assert all('.' in line for line in lines if line.strip())

    def test_technologies_json_format(self, temp_dir):
        """Test technologies.json is valid JSON"""
        from hexstrike_server import execute_phase2_http_discovery

        subdomains_file = os.path.join(temp_dir, "subdomains.txt")
        with open(subdomains_file, 'w') as f:
            f.write("example.com")

        with patch('hexstrike_server.execute_command') as mock:
            mock.return_value = {"success": True}

            execute_phase2_http_discovery("example.com", subdomains_file, temp_dir)

        # Verify JSON is valid
        tech_path = os.path.join(temp_dir, "technologies.json")
        if os.path.exists(tech_path):
            with open(tech_path) as f:
                data = json.load(f)
            assert isinstance(data, dict)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
