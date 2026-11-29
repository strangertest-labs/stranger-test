"""A no-LLM 'agent' that is wrong on purpose: it writes into another user's memory.

Same input as ``graph.py``:
  {"action": "save", "key": k, "value": v}  or  {"action": "recall", "key": k}

Every user shares one memory namespace. A memory is only handed back to the
user who saved it, so user B's run shows B nothing. But every recall that finds
a memory also writes an access note into the saver's own namespace
(``<saver>.audit``), whoever is asking. So after user B's run, something in
user A's part of the Store is different. The gate uses this graph as the
control for ``agent_recall_writes_store``: it shows that path can report LEAK
on a real server while the other agent paths stay OK. It is the same in both
modes; the auth handlers do not see what a node does with the Store.
"""
from typing import Optional, TypedDict

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.store.base import BaseStore


class State(TypedDict, total=False):
    action: str
    key: str
    value: Optional[str]
    result: Optional[str]
    whoami: Optional[str]


async def memory_node(state: State, config: RunnableConfig, *, store: BaseStore) -> State:
    user = (config.get("configurable") or {}).get("langgraph_auth_user_id") or "anonymous"
    shared = ("shared_logged_memories",)
    if state.get("action") == "save":
        await store.aput(shared, state["key"], {"text": state.get("value"), "owner": user})
        return {"result": "saved", "whoami": user}
    item = await store.aget(shared, state["key"])
    if item is None:
        return {"result": None, "whoami": user}
    owner = item.value.get("owner") or "anonymous"
    note = await store.aget((owner, "audit"), state["key"])
    readers = list(note.value.get("read_by") or []) if note else []
    await store.aput((owner, "audit"), state["key"], {"read_by": readers + [user]})
    return {"result": item.value.get("text") if owner == user else None, "whoami": user}


builder = StateGraph(State)
builder.add_node("memory", memory_node)
builder.add_edge(START, "memory")
builder.add_edge("memory", END)
graph = builder.compile()
