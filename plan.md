# HexStrike MCP to Claude-Bug-Bounty Migration & Upgrade Plan

## Overview
This plan outlines the steps to integrate the workflow orchestration, validation framework, and skills system from `claude-bug-bounty` into the `hexstrike-ai` MCP server. The goal is to move from simple tool execution to autonomous, professional bug bounty campaigns.

## Phases
1. **Phase 1: Foundation (skills, hooks, commands)** - Laying the groundwork for orchestration.
2. **Phase 2: Specialized agents (recon, hunter, validator, chain-builder, reporter)** - Building the intelligent actors.
3. **Phase 3: Validation engine (7-Question Gate, 4-Gate checklist)** - Implementing the core decision logic to filter false positives.

## Tracked Todos
- [x] Integrate 7-Question Gate logic (`validation/gates.py`).
- [x] Integrate 4-Gate Checklist logic (`validation/gates.py`).
- [x] Implement Hooks system (`hooks/hooks_manager.py`).
- [x] Implement Skills schema and loaders (`skills/`).
- [x] Wire up `/recon` command to `execute_full_recon_pipeline`.
- [x] Wire up `/hunt` command to `ActiveTestingOrchestrator`.
- [x] Wire up `/validate` command to `DecisionEngine`.
- [x] Wire up `/chain` command to detect simple bug chains.
- [x] Wire up `/report` command to generate Markdown reports.
- [ ] Implement robust Recon Agent.
- [ ] Implement robust Hunter Agent.
- [ ] Implement robust Chain-builder Agent.
- [ ] Implement robust Reporter Agent.
