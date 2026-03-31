#!/usr/bin/env python3
"""
HexStrike Hooks System
Event-driven workflow automation for campaign orchestration
"""

from typing import Callable, List, Dict, Any, Optional
import logging
from enum import Enum
from dataclasses import dataclass

logger = logging.getLogger(__name__)


class HookEvent(Enum):
    """Available hook events in the workflow"""
    SESSION_START = "SessionStart"
    SESSION_STOP = "SessionStop"
    RECON_COMPLETE = "ReconComplete"
    HUNT_FOUND = "HuntFound"
    VALIDATION_PASS = "ValidationPass"
    VALIDATION_FAIL = "ValidationFail"
    BEFORE_REPORT = "BeforeReport"
    REPORT_GENERATED = "ReportGenerated"
    CHAIN_DETECTED = "ChainDetected"


@dataclass
class HookContext:
    """Context passed to hook handlers"""
    event: HookEvent
    target: Optional[str] = None
    finding: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class HookHandler:
    """Manages event hooks and listeners"""
    
    def __init__(self):
        self.listeners: Dict[HookEvent, List[Callable]] = {
            event: [] for event in HookEvent
        }
        self.disabled_events = set()
    
    def register(self, event: HookEvent, handler: Callable) -> None:
        """Register a handler for an event"""
        self.listeners[event].append(handler)
        logger.debug(f"Registered handler for {event.value}")
    
    def unregister(self, event: HookEvent, handler: Callable) -> None:
        """Unregister a handler for an event"""
        if handler in self.listeners[event]:
            self.listeners[event].remove(handler)
            logger.debug(f"Unregistered handler for {event.value}")
    
    def disable_event(self, event: HookEvent) -> None:
        """Disable an event (won't trigger hooks)"""
        self.disabled_events.add(event)
    
    def enable_event(self, event: HookEvent) -> None:
        """Enable an event"""
        self.disabled_events.discard(event)
    
    def fire(self, context: HookContext) -> None:
        """Fire an event and call all registered handlers"""
        if context.event in self.disabled_events:
            logger.debug(f"Event {context.event.value} is disabled, skipping")
            return
        
        handlers = self.listeners.get(context.event, [])
        logger.info(f"🔔 Firing event: {context.event.value} ({len(handlers)} handlers)")
        
        for handler in handlers:
            try:
                handler(context)
            except Exception as e:
                logger.error(f"Error in hook handler: {e}")
    
    def list_listeners(self, event: Optional[HookEvent] = None) -> Dict[HookEvent, int]:
        """List number of listeners per event"""
        if event:
            return {event: len(self.listeners.get(event, []))}
        return {e: len(self.listeners.get(e, [])) for e in HookEvent}


# Global hook handler instance
_hook_handler: Optional[HookHandler] = None


def get_hook_handler() -> HookHandler:
    """Get the global hook handler"""
    global _hook_handler
    if _hook_handler is None:
        _hook_handler = HookHandler()
        _setup_default_hooks()
    return _hook_handler


def on(event: HookEvent) -> Callable:
    """Decorator to register a hook handler"""
    def decorator(func: Callable) -> Callable:
        get_hook_handler().register(event, func)
        return func
    return decorator


def fire_event(event: HookEvent, **kwargs) -> None:
    """Fire an event"""
    context = HookContext(event=event, **kwargs)
    get_hook_handler().fire(context)


def _setup_default_hooks() -> None:
    """Setup default hook handlers"""
    handler = get_hook_handler()
    
    # Default handlers for workflow guidance
    @on(HookEvent.SESSION_START)
    def on_session_start(ctx: HookContext):
        print("\n" + "="*70)
        print("🎯 BUG BOUNTY SESSION STARTED")
        print("="*70)
        print("\nWorkflow: /scope → /recon → /hunt → /validate → /report\n")
        print("Quick Tips:")
        print("  1. Run /scope to verify target assets are in-scope")
        print("  2. Run /recon to enumerate attack surface")
        print("  3. Run /hunt to find vulnerabilities (pick specific vuln class)")
        print("  4. Run /validate to check if finding is worth reporting")
        print("  5. Run /report to generate submission-ready report\n")
        print("="*70 + "\n")
    
    @on(HookEvent.SESSION_STOP)
    def on_session_stop(ctx: HookContext):
        print("\n" + "="*70)
        print("✅ SESSION ENDED")
        print("="*70)
        print("\nReminders:")
        print("  ✓ Did you save all findings?")
        print("  ✓ Did you validate before writing reports?")
        print("  ✓ Check findings/ and reports/ directories\n")
        print("="*70 + "\n")
    
    @on(HookEvent.RECON_COMPLETE)
    def on_recon_complete(ctx: HookContext):
        target = ctx.target or "target"
        print(f"\n✅ Reconnaissance complete for {target}")
        print(f"   Next: Run /hunt {target} to start hunting vulnerabilities\n")
    
    @on(HookEvent.HUNT_FOUND)
    def on_hunt_found(ctx: HookContext):
        if ctx.finding:
            print(f"\n🎯 Finding: {ctx.finding.get('type', 'unknown')}")
            print(f"   Endpoint: {ctx.finding.get('endpoint', 'unknown')}")
            print(f"   Next: Run /validate to check if this is worth reporting\n")
    
    @on(HookEvent.VALIDATION_PASS)
    def on_validation_pass(ctx: HookContext):
        print(f"\n✅ VALIDATION PASSED")
        print(f"   This finding is valid. Next: Run /report to generate submission\n")
    
    @on(HookEvent.VALIDATION_FAIL)
    def on_validation_fail(ctx: HookContext):
        reason = ctx.metadata.get('reason', 'unknown') if ctx.metadata else 'unknown'
        print(f"\n❌ VALIDATION FAILED")
        print(f"   Reason: {reason}")
        print(f"   Next: Move on to next target or bug class\n")
    
    @on(HookEvent.CHAIN_DETECTED)
    def on_chain_detected(ctx: HookContext):
        if ctx.metadata:
            chain_type = ctx.metadata.get('chain_type', 'unknown')
            print(f"\n🔗 CHAIN DETECTED: {chain_type}")
            print(f"   This bug can be escalated to increase bounty value")
            print(f"   Include both bugs in one report for maximum payout\n")
    
    logger.info("✓ Default hooks registered")


class WorkflowState:
    """Track workflow state for proper hook sequencing"""
    
    def __init__(self):
        self.current_target: Optional[str] = None
        self.current_finding: Optional[Dict[str, Any]] = None
        self.recon_complete = False
        self.hunt_running = False
    
    def start_recon(self, target: str) -> None:
        self.current_target = target
        self.recon_complete = False
        fire_event(HookEvent.SESSION_START, target=target)
    
    def finish_recon(self) -> None:
        self.recon_complete = True
        fire_event(HookEvent.RECON_COMPLETE, target=self.current_target)
    
    def find_vulnerability(self, finding: Dict[str, Any]) -> None:
        self.current_finding = finding
        fire_event(HookEvent.HUNT_FOUND, target=self.current_target, finding=finding)
    
    def validate_finding(self, passed: bool, reason: str = "") -> None:
        if passed:
            fire_event(HookEvent.VALIDATION_PASS, finding=self.current_finding)
        else:
            fire_event(HookEvent.VALIDATION_FAIL, finding=self.current_finding,
                      metadata={'reason': reason})
    
    def detect_chain(self, chain_type: str) -> None:
        fire_event(HookEvent.CHAIN_DETECTED, finding=self.current_finding,
                  metadata={'chain_type': chain_type})
    
    def generate_report(self) -> None:
        fire_event(HookEvent.BEFORE_REPORT, finding=self.current_finding)
        fire_event(HookEvent.REPORT_GENERATED, finding=self.current_finding)
    
    def end_session(self) -> None:
        fire_event(HookEvent.SESSION_STOP)


# Global workflow state
_workflow_state: Optional[WorkflowState] = None


def get_workflow_state() -> WorkflowState:
    """Get the global workflow state"""
    global _workflow_state
    if _workflow_state is None:
        _workflow_state = WorkflowState()
    return _workflow_state


if __name__ == "__main__":
    # Test hooks
    logging.basicConfig(level=logging.INFO)
    
    state = get_workflow_state()
    state.start_recon("target.com")
    state.finish_recon()
    state.find_vulnerability({
        'type': 'IDOR',
        'endpoint': '/api/invoices/{id}',
        'severity': 'High'
    })
    state.validate_finding(True)
    state.detect_chain("IDOR → PUT/DELETE")
    state.generate_report()
    state.end_session()
