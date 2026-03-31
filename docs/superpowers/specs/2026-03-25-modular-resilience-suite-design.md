# 2026-03-25 HexStrike AI: Modular Resilience Suite Design

## Overview
HexStrike AI's fault-tolerant system depends on the `IntelligentErrorHandler` (v11.0) and `ParameterOptimizer`. This design introduces a modular unit testing suite to ensure these components correctly classify errors, suggest viable recovery strategies, and adapt tool parameters under stress or adversarial conditions.

## Goals
- **Total Coverage**: Exhaustively test error classification for all supported `ErrorType` patterns.
- **Stateful Validation**: Verify the system's ability to "learn" from repeated failures via `error_history`.
- **Adversarial Resilience**: Ensure malformed or ambiguous error messages do not crash the handler or lead to incorrect recovery actions.
- **Stealth Integrity**: Confirm that `ParameterOptimizer` correctly enforces stealth settings when a WAF is detected.

## Components

### 1. `test_intelligent_handler.py`
- **Error Classification Matrix**: Uses a parameterized test to feed hundreds of real-world tool error strings (e.g., "Connection Timeout", "429 Too Many Requests") to `classify_error()`.
- **Strategy Selection Engine**:
    - Verifies that `_select_best_strategy()` transitions from `RETRY_WITH_BACKOFF` to `ESCALATE_TO_HUMAN` as `attempt_count` increases.
    - Mocks `psutil` to test resource-aware recovery (e.g., reducing threads when CPU > 80%).
- **History & Stats**: Confirms `error_history` accurately reflects the sequence of failures and that `get_error_statistics()` provides valid monitoring data.

### 2. `test_parameter_optimizer.py`
- **Contextual Optimization**: Tests that `optimize_parameters_advanced()` correctly adapts based on `detected_tech` (e.g., adding `.aspx` extensions for .NET targets).
- **Stealth & WAF Protection**: Verifies that `_stealth_mode` flags correctly override user parameters to minimize detection risk.
- **Recovery Plan Logic**: Tests `handle_tool_failure()` to ensure it returns a valid `recovery_plan` with increased timeouts and reduced concurrency.

## Testing Strategy
- **Isolation**: Each component will be tested with its dependencies (e.g., `TechDetector`, `PerformanceMonitor`) mocked to ensure pure unit tests.
- **Adversarial Inputs**: Intentionally provide strings with mixed keywords (e.g., "Timeout but Permission Denied") to verify keyword prioritization.
- **Performance Benchmarking**: Measure the time taken to classify errors to ensure no performance degradation as the error history grows.

## Success Criteria
- [ ] 100% of defined `ErrorType` patterns correctly classified.
- [ ] Recovery strategies correctly escalate after reaching `max_attempts`.
- [ ] Stealth settings successfully override aggressive parameters when WAF flags are set.
- [ ] Zero crashes when processing malformed or empty error contexts.
