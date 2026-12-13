"""Unified 6-category tool action label single source of truth (pure stdlib, L0 leaf)."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from types import MappingProxyType
from typing import Any, Literal

ToolCategory = Literal["read", "edit", "exec", "search", "collab", "memory"]

DEFAULT_ACTION_LABEL: str = "正在思考处理\u2026"

ACTION_CATEGORY_LABELS: Mapping[ToolCategory, str] = MappingProxyType(
    {
        "read": "正在查阅文件",
        "edit": "正在修改文件",
        "exec": "正在执行命令",
        "search": "正在检索资料",
        "collab": "正在协同调度",
        "memory": "正在整理记忆",
    }
)

RETIRED_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "view_file",
        "view_file_outline",
        "view_code_item",
        "replace_file_content",
        "multi_replace_file_content",
        "post_message",
        "read_board",
        "swarm_wait",
    }
)

_CATEGORY_TOOL_SETS: tuple[tuple[ToolCategory, tuple[str, ...]], ...] = (
    (
        "read",
        (
            "read_file",
            "read",
            "open_file",
            "file_read",
            "get_file",
            "cat",
            "ls",
            "list_dir",
            "list_directory",
            "list_files",
            "notebook_read",
            "notebookread",
            "view_image",
            "image",
            "pdf",
            "read_resource",
            "read_terminal",
            "inspect_file",
        ),
    ),
    (
        "edit",
        (
            "edit_file",
            "write_file",
            "write_to_file",
            "edit",
            "write",
            "multi_edit",
            "multiedit",
            "notebook_edit",
            "notebookedit",
            "apply_patch",
            "patch",
            "patch_file",
            "create_file",
            "update_file",
            "delete_file",
            "move_file",
            "rename_file",
            "file_write",
            "file_edit",
        ),
    ),
    (
        "exec",
        (
            "run_command",
            "bash",
            "shell",
            "shell_command",
            "exec",
            "exec_command",
            "execute_command",
            "terminal",
            "run_shell",
            "run_shell_command",
            "command_status",
            "send_command_input",
            "write_stdin",
            "process",
            "manage_task",
            "kill_shell",
            "bash_output",
            "computer",
            "computer_use",
        ),
    ),
    (
        "search",
        (
            "grep_search",
            "grep",
            "ripgrep",
            "find_by_name",
            "glob",
            "find_files",
            "search_files",
            "codebase_search",
            "semantic_search",
            "search_web",
            "web_search",
            "websearch",
            "web_fetch",
            "webfetch",
            "read_url_content",
            "fetch_url",
            "browser_search",
            "browser",
            "tool_search",
            "toolsearch",
            "list_code_usages",
            "lsp",
        ),
    ),
    (
        "collab",
        (
            "invoke_subagent",
            "manage_subagents",
            "send_message",
            "sendmessage",
            "update_steps",
            "update_plan",
            "schedule",
            "swarm",
            "run_workflow",
            "ask_question",
            "ask_user_question",
            "askuserquestion",
            "task",
            "agent",
            "team_create",
            "teamcreate",
            "team_delete",
            "teamdelete",
            "sessions_spawn",
            "sessions_send",
            "sessions_list",
            "subagents",
            "cron",
            "cron_create",
            "croncreate",
            "cron_delete",
            "crondelete",
            "cron_list",
            "cronlist",
            "task_create",
            "taskcreate",
            "task_update",
            "taskupdate",
            "task_list",
            "tasklist",
            "task_get",
            "taskget",
            "task_output",
            "taskoutput",
            "task_stop",
            "taskstop",
            "todo_write",
            "todowrite",
            "todo_read",
            "todoread",
            "enter_plan_mode",
            "enterplanmode",
            "exit_plan_mode",
            "exitplanmode",
            "plan_mode",
            "skill",
        ),
    ),
    (
        "memory",
        (
            "memory",
            "memory_read",
            "memory_write",
            "memory_get",
            "memory_set",
            "memory_search",
            "memory_store",
            "memory_save",
            "memory_delete",
            "memory_list",
            "memory_update",
            "save_memory",
            "read_memory",
            "write_memory",
            "search_memory",
            "store_memory",
            "recall_memory",
            "delete_memory",
            "list_memories",
            "remember",
            "forget",
            "knowledge_search",
            "knowledge_read",
            "knowledge_write",
            "wiki_query",
            "wiki_ingest",
            "wiki_lint",
            "note_write",
            "note_read",
        ),
    ),
)

_RAW_TOOL_NAME_TO_CATEGORY: dict[str, ToolCategory] = {}
for _cat, _names in _CATEGORY_TOOL_SETS:
    for _name in _names:
        _RAW_TOOL_NAME_TO_CATEGORY[_name] = _cat

TOOL_NAME_TO_CATEGORY: Mapping[str, ToolCategory] = MappingProxyType(_RAW_TOOL_NAME_TO_CATEGORY)

PATH_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read_file",
        "read",
        "open_file",
        "file_read",
        "get_file",
        "edit_file",
        "write_file",
        "write_to_file",
        "edit",
        "write",
        "multi_edit",
        "multiedit",
        "notebook_read",
        "notebookread",
        "notebook_edit",
        "notebookedit",
        "apply_patch",
        "patch",
        "patch_file",
        "create_file",
        "update_file",
        "delete_file",
        "move_file",
        "rename_file",
        "file_write",
        "file_edit",
        "inspect_file",
    }
)

_DOT_NAMESPACE_PREFIXES: frozenset[str] = frozenset(
    {
        "functions",
        "tools",
        "default_api",
        "builtin",
        "multi_tool_use",
        "mcp",
        "tool",
        "api",
    }
)


def normalize_tool_name(raw_name: Any) -> str:
    """Normalize tool identifiers across CLI namespaces; retired tool names short-circuit to empty."""
    if raw_name is None:
        return ""
    name = str(raw_name).strip().lower()
    if not name:
        return ""
    if ":" in name:
        tail = name.rsplit(":", 1)[-1].strip()
        if tail:
            name = tail
    if "/" in name:
        tail = name.rsplit("/", 1)[-1].strip()
        if tail:
            name = tail
    if "." in name:
        prefix = name.split(".", 1)[0].strip()
        if prefix in _DOT_NAMESPACE_PREFIXES:
            tail = name.rsplit(".", 1)[-1].strip()
            if tail:
                name = tail
    if name.startswith("mcp__") and name.count("__") >= 2:
        tail = name.rsplit("__", 1)[-1].strip()
        if tail:
            name = tail
    if name in RETIRED_TOOL_NAMES:
        return ""
    return name


def resolve_tool_category(raw_name: Any) -> ToolCategory | None:
    """Resolve a raw or namespaced tool name into one of the 6 canonical categories, or None."""
    norm = normalize_tool_name(raw_name)
    if not norm:
        return None
    return TOOL_NAME_TO_CATEGORY.get(norm)


def resolve_tool_label(raw_name: Any, *, default: str = DEFAULT_ACTION_LABEL) -> str:
    """Resolve a raw or namespaced tool name into its canonical Chinese action label."""
    cat = resolve_tool_category(raw_name)
    if cat is None:
        return default
    return ACTION_CATEGORY_LABELS[cat]


def is_path_tool(raw_name: Any) -> bool:
    """Return True if raw_name resolves to an active file/path tool (excludes retired names)."""
    norm = normalize_tool_name(raw_name)
    return bool(norm and norm in PATH_TOOL_NAMES)


def resolve_tool_calls_label(
    tool_calls: Any,
    *,
    default: str = DEFAULT_ACTION_LABEL,
    empty_default: str = "",
) -> str:
    """Resolve the last mapping entry in a tool_calls sequence into its canonical action label."""
    if not isinstance(tool_calls, Sequence) or isinstance(tool_calls, (str, bytes, bytearray)) or not tool_calls:
        return empty_default
    for item in reversed(tool_calls):
        if isinstance(item, Mapping):
            fn = item.get("function")
            fn_name = fn.get("name") if isinstance(fn, Mapping) else ""
            raw_name = item.get("name") or fn_name or ""
            return resolve_tool_label(raw_name, default=default)
    return default


class ToolLabelMapping(Mapping[str, str]):
    """Read-only immutable mapping from raw/namespaced active tool names to canonical action labels."""

    __slots__ = ()

    def __getitem__(self, key: str) -> str:
        cat = resolve_tool_category(key)
        if cat is None:
            raise KeyError(key)
        return ACTION_CATEGORY_LABELS[cat]

    def __iter__(self) -> Iterator[str]:
        return iter(TOOL_NAME_TO_CATEGORY)

    def __len__(self) -> int:
        return len(TOOL_NAME_TO_CATEGORY)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return resolve_tool_category(key) is not None

    def get(self, key: str, default: Any = None) -> Any:
        cat = resolve_tool_category(key)
        if cat is None:
            return default
        return ACTION_CATEGORY_LABELS[cat]

    def __repr__(self) -> str:
        return f"ToolLabelMapping({len(self)} active tools)"


TOOL_LABELS: ToolLabelMapping = ToolLabelMapping()
