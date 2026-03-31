#!/usr/bin/env python3
"""
HexStrike Skill System Loader
Loads and manages modular expertise skills for AI agent decision-making
"""

import yaml
import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class SkillCategory(Enum):
    """Skill categories for organization"""
    BUG_BOUNTY = "bug-bounty"
    REPORTING = "reporting"
    VALIDATION = "validation"
    RECON = "recon"
    HUNTING = "hunting"
    AI_TESTING = "ai-testing"
    CHAIN_BUILDING = "chain-building"
    THREAT_HUNTING = "threat-hunting"
    WEB3_AUDIT = "web3-audit"


@dataclass
class SkillMetadata:
    """Metadata about a skill"""
    name: str
    display_name: str
    version: str
    author: str
    category: SkillCategory
    requires_mcp_tools: List[str] = field(default_factory=list)
    requires_external_tools: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)


@dataclass
class WorkflowStep:
    """A single step in a workflow"""
    name: str
    description: str
    tools: List[str] = field(default_factory=list)
    output: str = ""


@dataclass
class Skill:
    """Complete skill definition"""
    metadata: SkillMetadata
    description: str
    workflow: List[WorkflowStep]
    knowledge_base: Dict[str, Any]
    decision_points: Dict[str, Any]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert skill to dictionary"""
        return {
            'metadata': {
                'name': self.metadata.name,
                'display_name': self.metadata.display_name,
                'version': self.metadata.version,
                'author': self.metadata.author,
                'category': self.metadata.category.value,
                'requires_mcp_tools': self.metadata.requires_mcp_tools,
                'tags': self.metadata.tags,
            },
            'description': self.description,
            'workflow': [
                {
                    'name': step.name,
                    'description': step.description,
                    'tools': step.tools,
                    'output': step.output,
                }
                for step in self.workflow
            ],
            'knowledge_base': self.knowledge_base,
            'decision_points': self.decision_points,
        }


class SkillLoader:
    """Loads and manages skills from YAML files"""
    
    def __init__(self, skills_dir: str = "skills"):
        self.skills_dir = Path(skills_dir)
        self.skills: Dict[str, Skill] = {}
        self.skill_index: Dict[str, str] = {}  # Map skill names to filenames
        
    def load_skill(self, skill_file: str) -> Optional[Skill]:
        """Load a single skill from YAML file"""
        try:
            skill_path = self.skills_dir / skill_file
            
            if not skill_path.exists():
                logger.warning(f"Skill file not found: {skill_path}")
                return None
            
            with open(skill_path, 'r') as f:
                data = yaml.safe_load(f)
            
            if 'skill' not in data:
                logger.error(f"Invalid skill format in {skill_file}: missing 'skill' key")
                return None
            
            skill_data = data['skill']
            
            # Parse metadata
            metadata = SkillMetadata(
                name=skill_data.get('name'),
                display_name=skill_data.get('display_name'),
                version=skill_data.get('version'),
                author=skill_data.get('metadata', {}).get('author'),
                category=SkillCategory(skill_data.get('category')),
                requires_mcp_tools=skill_data.get('metadata', {}).get('requires_mcp_tools', []),
                tags=skill_data.get('metadata', {}).get('tags', []),
            )
            
            # Parse workflow
            workflow_steps = []
            for step_data in skill_data.get('workflow', {}).get('steps', []):
                step = WorkflowStep(
                    name=step_data.get('name'),
                    description=step_data.get('description'),
                    tools=step_data.get('tools', []),
                    output=step_data.get('output', ''),
                )
                workflow_steps.append(step)
            
            # Parse knowledge base and decision points
            knowledge_base = skill_data.get('knowledge_base', {})
            decision_points = skill_data.get('decision_points', {})
            
            # Create skill object
            skill = Skill(
                metadata=metadata,
                description=skill_data.get('description'),
                workflow=workflow_steps,
                knowledge_base=knowledge_base,
                decision_points=decision_points,
            )
            
            # Register skill
            self.skills[metadata.name] = skill
            self.skill_index[metadata.name] = skill_file
            
            logger.info(f"✓ Loaded skill: {metadata.display_name} v{metadata.version}")
            return skill
            
        except yaml.YAMLError as e:
            logger.error(f"YAML parsing error in {skill_file}: {e}")
            return None
        except Exception as e:
            logger.error(f"Error loading skill {skill_file}: {e}")
            return None
    
    def load_all_skills(self) -> Dict[str, Skill]:
        """Load all skills from the skills directory"""
        if not self.skills_dir.exists():
            logger.warning(f"Skills directory not found: {self.skills_dir}")
            return {}
        
        yaml_files = list(self.skills_dir.glob("*.yaml")) + list(self.skills_dir.glob("*.yml"))
        
        # Exclude schema file
        yaml_files = [f for f in yaml_files if f.name != 'skill_schema.yaml']
        
        logger.info(f"Found {len(yaml_files)} skill files to load")
        
        for skill_file in yaml_files:
            self.load_skill(skill_file.name)
        
        return self.skills
    
    def get_skill(self, skill_name: str) -> Optional[Skill]:
        """Get a loaded skill by name"""
        return self.skills.get(skill_name)
    
    def get_skills_by_category(self, category: SkillCategory) -> List[Skill]:
        """Get all skills in a category"""
        return [
            skill for skill in self.skills.values()
            if skill.metadata.category == category
        ]
    
    def get_skills_by_tag(self, tag: str) -> List[Skill]:
        """Get all skills with a specific tag"""
        return [
            skill for skill in self.skills.values()
            if tag in skill.metadata.tags
        ]
    
    def list_skills(self) -> List[Dict[str, Any]]:
        """List all loaded skills with metadata"""
        return [
            {
                'name': skill.metadata.name,
                'display_name': skill.metadata.display_name,
                'version': skill.metadata.version,
                'category': skill.metadata.category.value,
                'tags': skill.metadata.tags,
                'description': skill.description,
            }
            for skill in self.skills.values()
        ]
    
    def export_skill_json(self, skill_name: str) -> Optional[str]:
        """Export a skill as JSON"""
        skill = self.get_skill(skill_name)
        if not skill:
            return None
        return json.dumps(skill.to_dict(), indent=2)


# Global skill loader instance
_skill_loader: Optional[SkillLoader] = None


def initialize_skills(skills_dir: str = "skills") -> SkillLoader:
    """Initialize the global skill loader"""
    global _skill_loader
    _skill_loader = SkillLoader(skills_dir)
    _skill_loader.load_all_skills()
    return _skill_loader


def get_skill_loader() -> SkillLoader:
    """Get the global skill loader"""
    global _skill_loader
    if _skill_loader is None:
        _skill_loader = initialize_skills()
    return _skill_loader


def load_skill(skill_name: str) -> Optional[Skill]:
    """Load a specific skill"""
    loader = get_skill_loader()
    return loader.get_skill(skill_name)


def list_all_skills() -> List[Dict[str, Any]]:
    """List all available skills"""
    loader = get_skill_loader()
    return loader.list_skills()


if __name__ == "__main__":
    # Test the loader
    logging.basicConfig(level=logging.INFO)
    loader = initialize_skills()
    skills = loader.list_skills()
    
    print(f"\n{'='*60}")
    print(f"Loaded {len(skills)} skills:")
    print(f"{'='*60}\n")
    
    for skill in skills:
        print(f"  📚 {skill['display_name']} (v{skill['version']})")
        print(f"     Category: {skill['category']}")
        print(f"     Tags: {', '.join(skill['tags'])}")
        print(f"     {skill['description'][:60]}...")
        print()
