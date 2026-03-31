# Modular Resilience Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a comprehensive unit testing suite for the `IntelligentErrorHandler` and `ParameterOptimizer` in `hexstrike_server.py` to verify error classification, recovery strategy selection, and contextual parameter optimization.

**Architecture:** Two new test files (`test_intelligent_handler.py` and `test_parameter_optimizer.py`) using `pytest` and `unittest.mock`.

**Tech Stack:** Python 3, Pytest, unittest.mock, psutil.

---

### Task 1: Initialize Modular Resilience Suite Tests

**Files:**
- Create: `tests/test_intelligent_handler.py`
- Create: `tests/test_parameter_optimizer.py`

- [ ] **Step 1: Create `tests/test_intelligent_handler.py` with base setup**

```python
import pytest
from unittest.mock import Mock, patch, MagicMock
from hexstrike_server import IntelligentErrorHandler, ErrorType, RecoveryAction

class TestIntelligentErrorHandler:
    @pytest.fixture
    def handler(self):
        return IntelligentErrorHandler()
```

- [ ] **Step 2: Create `tests/test_parameter_optimizer.py` with base setup**

```python
import pytest
from unittest.mock import Mock, patch, MagicMock
from hexstrike_server import ParameterOptimizer, ErrorType

class TestParameterOptimizer:
    @pytest.fixture
    def optimizer(self):
        return ParameterOptimizer()
```

- [ ] **Step 3: Verify tests are discovered**

Run: `python -m pytest tests/test_intelligent_handler.py tests/test_parameter_optimizer.py --collect-only`
Expected: 0 tests collected (since no test methods yet).

- [ ] **Step 4: Commit initial setup**

```bash
git add tests/test_intelligent_handler.py tests/test_parameter_optimizer.py
git commit -m "test: initialize modular resilience suite"
```

### Task 2: Test `IntelligentErrorHandler.classify_error()`

**Files:**
- Modify: `tests/test_intelligent_handler.py`

- [ ] **Step 1: Add parameterized test for error classification**

```python
    @pytest.mark.parametrize("error_msg, expected_type", [
        ("operation timed out", ErrorType.TIMEOUT),
        ("permission denied for /root", ErrorType.PERMISSION_DENIED),
        ("connection refused", ErrorType.NETWORK_UNREACHABLE),
        ("rate limit exceeded (429)", ErrorType.RATE_LIMITED),
        ("command 'amass' not found", ErrorType.TOOL_NOT_FOUND),
        ("invalid option --help", ErrorType.INVALID_PARAMETERS),
        ("no space left on device", ErrorType.RESOURCE_EXHAUSTED),
        ("invalid credentials for api", ErrorType.AUTHENTICATION_FAILED),
        ("dns resolution failed", ErrorType.TARGET_UNREACHABLE),
        ("json decode error", ErrorType.PARSING_ERROR),
        ("totally unknown weird error", ErrorType.UNKNOWN),
    ])
    def test_classify_error_patterns(self, handler, error_msg, expected_type):
        assert handler.classify_error(error_msg) == expected_type
```

- [ ] **Step 2: Add test for exception-based classification**

```python
    def test_classify_error_exceptions(self, handler):
        assert handler.classify_error("msg", TimeoutError()) == ErrorType.TIMEOUT
        assert handler.classify_error("msg", PermissionError()) == ErrorType.PERMISSION_DENIED
        assert handler.classify_error("msg", ConnectionError()) == ErrorType.NETWORK_UNREACHABLE
        assert handler.classify_error("msg", FileNotFoundError()) == ErrorType.TOOL_NOT_FOUND
```

- [ ] **Step 3: Run tests and verify PASS**

Run: `pytest tests/test_intelligent_handler.py -v`

- [ ] **Step 4: Commit classification tests**

```bash
git commit -am "test: add error classification matrix"
```

### Task 3: Test `IntelligentErrorHandler` Strategy Selection

**Files:**
- Modify: `tests/test_intelligent_handler.py`

- [ ] **Step 1: Add test for strategy selection by attempt count**

```python
    def test_select_best_strategy_escalation(self, handler):
        # Mock ErrorContext
        from hexstrike_server import ErrorContext
        from datetime import datetime
        
        def create_context(attempts):
            return ErrorContext(
                tool_name="nmap",
                target="example.com",
                parameters={},
                error_type=ErrorType.TIMEOUT,
                error_message="timeout",
                attempt_count=attempts,
                timestamp=datetime.now(),
                stack_trace="",
                system_resources={}
            )

        # First attempt for TIMEOUT should be RETRY_WITH_BACKOFF
        strategies = handler.recovery_strategies[ErrorType.TIMEOUT]
        strategy = handler._select_best_strategy(strategies, create_context(1))
        assert strategy.action == RecoveryAction.RETRY_WITH_BACKOFF

        # After max_attempts (TIMEOUT max_attempts is 3 for RETRY_WITH_BACKOFF)
        # It should escalate to human
        strategy = handler._select_best_strategy(strategies, create_context(10))
        assert strategy.action == RecoveryAction.ESCALATE_TO_HUMAN
```

- [ ] **Step 2: Add test for resource-aware recovery**

```python
    @patch('psutil.cpu_percent', return_value=95.0)
    @patch('psutil.virtual_memory')
    def test_get_system_resources(self, mock_mem, mock_cpu, handler):
        mock_mem.return_value.percent = 90.0
        resources = handler._get_system_resources()
        assert resources["cpu_percent"] == 95.0
        assert resources["memory_percent"] == 90.0
```

- [ ] **Step 3: Run tests and verify PASS**

Run: `pytest tests/test_intelligent_handler.py -v`

- [ ] **Step 4: Commit strategy tests**

```bash
git commit -am "test: add strategy selection and resource awareness"
```

### Task 4: Test `ParameterOptimizer` Contextual Optimization

**Files:**
- Modify: `tests/test_parameter_optimizer.py`

- [ ] **Step 1: Add test for technology-specific optimizations**

```python
    def test_apply_technology_optimizations_wordpress(self, optimizer):
        params = {"target": "example.com"}
        tech = {"cms": ["wordpress"], "web_servers": ["apache"]}
        
        # Test for gobuster
        optimized = optimizer._apply_technology_optimizations("gobuster", params, tech)
        assert "wp-content" in optimized.get("additional_paths", "")
        assert "php" in optimized.get("extensions", "")
```

- [ ] **Step 2: Add test for stealth mode overrides**

```python
    def test_apply_profile_optimizations_stealth_override(self, optimizer):
        # If _stealth_mode is True, it should force stealth settings even if 'normal' profile requested
        params = {"target": "example.com", "_stealth_mode": True}
        
        with patch.dict(optimizer.optimization_profiles, {
            "nmap": {
                "normal": {"timing": "-T4"},
                "stealth": {"timing": "-T1"}
            }
        }):
            optimized = optimizer._apply_profile_optimizations("nmap", params, "normal")
            assert optimized["timing"] == "-T1"
```

- [ ] **Step 3: Run tests and verify PASS**

Run: `pytest tests/test_parameter_optimizer.py -v`

- [ ] **Step 4: Commit parameter optimizer tests**

```bash
git commit -am "test: add contextual optimization and stealth overrides"
```

### Task 5: Test Adversarial and Edge Cases

**Files:**
- Modify: `tests/test_intelligent_handler.py`

- [ ] **Step 1: Add test for ambiguous error strings**

```python
    def test_ambiguous_error_prioritization(self, handler):
        # String contains both 'timeout' and 'denied'
        msg = "Operation timed out but access was denied"
        # Handler currently checks patterns in order defined in _initialize_error_patterns
        # In hexstrike_server.py, Timeout patterns are first.
        error_type = handler.classify_error(msg)
        assert error_type == ErrorType.TIMEOUT
```

- [ ] **Step 2: Add test for malformed human suggestions**

```python
    def test_human_suggestions_fallback(self, handler):
        from hexstrike_server import ErrorContext
        from datetime import datetime
        
        context = ErrorContext(
            tool_name="unknown_tool",
            target="target",
            parameters={},
            error_type=ErrorType.UNKNOWN,
            error_message="???",
            attempt_count=1,
            timestamp=datetime.now(),
            stack_trace="",
            system_resources={}
        )
        suggestions = handler._get_human_suggestions(context)
        assert len(suggestions) > 0
        assert "Review error details" in suggestions[0]
```

- [ ] **Step 3: Run all new tests and verify PASS**

Run: `pytest tests/test_intelligent_handler.py tests/test_parameter_optimizer.py -v`

- [ ] **Step 4: Commit final resilience tests**

```bash
git commit -am "test: add adversarial and edge case resilience"
```
