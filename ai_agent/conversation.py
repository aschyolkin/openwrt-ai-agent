from __future__ import annotations

import json
from typing import Any

from .errors import AgentError


def encoded_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def conversation_turns(messages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    turns: list[list[dict[str, Any]]] = []
    for message in messages:
        if message.get("role") == "user":
            turns.append([])
        if turns and message.get("role") != "system":
            turns[-1].append(message)
    return turns


def recent_messages(messages: list[dict[str, Any]], max_chars: int) -> list[dict[str, Any]]:
    """Select whole recent turns in one pass; always include the latest turn."""
    selected = []
    used = 2  # JSON array brackets.
    for turn in reversed(conversation_turns(messages)):
        size = sum(encoded_size(item) + 1 for item in turn)
        if selected and used + size - 1 > max_chars:
            break
        selected.append(turn)
        used += size
    return [message for turn in reversed(selected) for message in turn]


def bounded_history(messages: list[dict[str, Any]], max_chars: int) -> list[dict[str, Any]]:
    """Bound serialized history, excluding the fixed system prompt and schemas.

    Never edit user requests or tool arguments. Trim old turns first, then
    result bodies; if call metadata alone is too large, drop complete older
    tool exchanges. Changes affect only the LLM view, not the stored transcript.
    """
    summaries = [dict(item) for item in messages if item.get("role") == "system"]
    summary_size = sum(encoded_size(item) + 1 for item in summaries)
    recent = recent_messages(messages, max_chars - summary_size)
    result = summaries + [dict(item) for item in recent]
    size = encoded_size(result)
    # Preserve tool arguments and output before optional reasoning from prior calls.
    for item in result:
        if size <= max_chars:
            break
        if item.get("role") == "assistant" and item.get("reasoning_content"):
            size -= encoded_size(item["reasoning_content"]) - 2
            item["reasoning_content"] = ""
    # Keep newer evidence in preference to old summaries and old result bodies.
    candidates = [item for item in result if item.get("role") == "system"]
    candidates += [item for item in result if item.get("role") not in {"system", "user"}]
    for item in candidates:
        if size <= max_chars:
            break
        content = item.get("content")
        if not isinstance(content, str) or not content:
            continue
        original_size = encoded_size(item)

        def shortened(length: int) -> str:
            tail = content[-length:] if length else ""
            if item.get("role") == "tool":
                return json.dumps({
                    "context_truncated": True,
                    "message": "Earlier tool output shortened; request a narrower page if needed.",
                    "preview_tail": tail,
                }, ensure_ascii=False, separators=(",", ":"))
            return "[Earlier content shortened]\n" + tail

        item["content"] = shortened(0)
        minimum_size = encoded_size(item)
        if minimum_size >= original_size:
            item["content"] = content
            continue
        budget = max(minimum_size, original_size - (size - max_chars))
        low, high = 0, len(content)
        while low < high:
            middle = (low + high + 1) // 2
            item["content"] = shortened(middle)
            if encoded_size(item) <= budget:
                low = middle
            else:
                high = middle - 1
        item["content"] = shortened(low)
        size += encoded_size(item) - original_size

    # Arguments and IDs must remain exact. Remove an entire old exchange if
    # their overhead still exceeds the budget; always retain the latest one.
    while size > max_chars:
        starts = [i for i, item in enumerate(result) if item.get("tool_calls")]
        if len(starts) < 2:
            raise AgentError(
                "conversation_budget_exceeded",
                "Запрос и последний tool-call не помещаются в лимит контекста; "
                "сократите запрос или увеличьте conversation_max_chars",
            )
        start = starts[0]
        end = start + 1
        while end < len(result) and result[end].get("role") == "tool":
            end += 1
        del result[start:end]
        size = encoded_size(result)
    return result
