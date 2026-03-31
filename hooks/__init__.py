"""Hooks package for event-driven workflow automation"""

from .hooks_manager import (
    HookEvent,
    HookContext,
    HookHandler,
    get_hook_handler,
    on,
    fire_event,
    WorkflowState,
    get_workflow_state,
)

__all__ = [
    'HookEvent',
    'HookContext',
    'HookHandler',
    'get_hook_handler',
    'on',
    'fire_event',
    'WorkflowState',
    'get_workflow_state',
]
