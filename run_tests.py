#!/usr/bin/env python3
"""
Comprehensive Test Runner for HexStrike AI

This script runs the full test suite and generates detailed reports.
"""

import sys
import os
import subprocess
import argparse
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run_command(cmd_list, description):
    """Run a shell command and return success status"""
    print(f"\n{'='*70}")
    print(f"Running: {description}")
    print(f"Command: {' '.join(cmd_list)}")
    print('='*70)

    result = subprocess.run(cmd_list, shell=False)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description='Run HexStrike AI Test Suite')
    parser.add_argument('--unit', action='store_true', help='Run unit tests only')
    parser.add_argument('--integration', action='store_true', help='Run integration tests')
    parser.add_argument('--security', action='store_true', help='Run security tests')
    parser.add_argument('--fault-tolerance', action='store_true', help='Run fault tolerance tests')
    parser.add_argument('--coverage', action='store_true', help='Generate coverage report')
    parser.add_argument('--all', action='store_true', help='Run all tests')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')

    args = parser.parse_args()

    # If no specific flags, run all tests
    if not any([args.unit, args.integration, args.security, args.fault_tolerance, args.coverage]):
        args.all = True

    verbose = ' -v' if args.verbose else ''
    coverage = ' --cov=. --cov-report=term-missing' if args.coverage else ''

    success = True

    # Test discovery
    print("\n" + "="*70)
    print("DISCOVERING TESTS")
    print("="*70)
    discovery_cmd = ["python", "-m", "pytest", "tests/", "--collect-only"]
    if args.verbose:
        discovery_cmd.append("-v")
    run_command(discovery_cmd, "Test Discovery")

    # Run specific test suites
    if args.unit or args.all:
        unit_cmd = ["python", "-m", "pytest", "tests/test_phases.py", "tests/test_recon_phases.py", "-x"]
        if args.verbose:
            unit_cmd.append("-v")
        if args.coverage:
            unit_cmd.extend(["--cov=.", "--cov-report=term-missing"])
        success &= run_command(unit_cmd, "Unit Tests")

    if args.integration or args.all:
        integration_cmd = ["python", "-m", "pytest", "tests/test_integration.py", "-x"]
        if args.verbose:
            integration_cmd.append("-v")
        if args.coverage:
            integration_cmd.extend(["--cov=.", "--cov-report=term-missing"])
        success &= run_command(integration_cmd, "Integration Tests")

    if args.security or args.all:
        security_cmd = ["python", "-m", "pytest", "tests/test_security.py", "-x"]
        if args.verbose:
            security_cmd.append("-v")
        if args.coverage:
            security_cmd.extend(["--cov=.", "--cov-report=term-missing"])
        success &= run_command(security_cmd, "Security Tests")

    if args.fault_tolerance or args.all:
        fault_cmd = ["python", "-m", "pytest", "tests/test_fault_tolerance.py", "-x"]
        if args.verbose:
            fault_cmd.append("-v")
        if args.coverage:
            fault_cmd.extend(["--cov=.", "--cov-report=term-missing"])
        success &= run_command(fault_cmd, "Fault Tolerance Tests")

    # Summary
    print("\n" + "="*70)
    if success:
        print("✅ ALL TESTS PASSED")
    else:
        print("❌ SOME TESTS FAILED")
    print("="*70)

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
