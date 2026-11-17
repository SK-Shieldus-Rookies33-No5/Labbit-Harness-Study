"""Scoped concrete Skill, MCP, and Shell ToolSpec adapters."""

from .mcp import MCPAdapter, MCPProtocolError, MCPStdioTransport, MCPToolPolicy, MCPTransport
from .shell import ShellAdapter, ShellCommandSpec, ShellExecutionResult, build_shell_tool
from .skill import SkillAdapter, SkillDefinition, build_skill_tool

__all__ = [
    "MCPAdapter",
    "MCPProtocolError",
    "MCPStdioTransport",
    "MCPToolPolicy",
    "MCPTransport",
    "ShellAdapter",
    "ShellCommandSpec",
    "ShellExecutionResult",
    "SkillAdapter",
    "SkillDefinition",
    "build_shell_tool",
    "build_skill_tool",
]
