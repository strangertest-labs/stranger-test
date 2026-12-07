# LangGraph's missing-handler warning, next to a two-user test

Since `langgraph-api` 0.10 the server logs a warning at startup when an app's
custom auth has `@auth.on` handlers for some paths and none for others. The
text begins "Custom auth has no handler registered for some dispatch paths" and
lists the uncovered paths. This page records, version by version, when that
warning appears and what a two-user test finds in the same setup.

Last run: 2026-12-05. Loopback only, `langgraph dev`, the sample app in
`integration/langgraph/app/`, two test users (`alice`, `bob`).

## The three setups

| Setup (`ST_SPIKE_MODE`) | What the app's auth does |
|---|---|
| `leaky` | `@auth.authenticate` only. No `@auth.on` handler at all. |
| `partial` | Adds `@auth.on.threads` (owner filter). Nothing for the Store or other resources. |
| `safe` | A global `@auth.on` owner filter, plus an `@auth.on.store()` rule that limits each user to their own namespace. |

## Results by version

"Leak" means user B read user A's memory on that many of the 11 paths the
check ran. `langgraph-sdk` 0.4.14 and `langgraph-cli` 0.4.45 in every row.

| `langgraph-api` | `leaky`: warning | `leaky`: result | `partial`: warning | `partial`: result | `safe`: warning | `safe`: result |
|---|---|---|---|---|---|---|
| 0.9.1 (before the warning existed) | none | leak, 9 of 11 | none | leak, 3 of 11 | none | OK |
| 0.10.3 | none | leak, 9 of 11 | **fired** | leak, 3 of 11 | none | OK |
| 0.14.9 | none | leak, 9 of 11 | **fired** | leak, 3 of 11 | none | OK |
| 0.19.3 | none | leak, 9 of 11 | **fired** | leak, 3 of 11 | none | OK |
| 0.20.0rc5 (release candidate) | none | leak, 9 of 11 | **fired** | leak, 3 of 11 | none | OK |

The 9 paths in `leaky`: `thread_get`, `thread_state`, `thread_history`,
`thread_search`, `store_get`, `store_search_namespace`, `store_search_all`,
`agent_recall`, `agent_recall_steps`. The 3 in `partial` are the Store ones:
`store_get`, `store_search_namespace`, `store_search_all`.

## What this shows

- The warning works for the setup it was built for. An app that protects
  threads and forgets the Store is told so at startup, with the list of paths.
- **The most open setup gets no warning.** An app that authenticates callers
  and registers no `@auth.on` handler starts quietly, on every version tested,
  and every signed-in user can read every other user's threads and Store items.
- This is a stated choice, not an oversight. The server skips the warning when
  no handler is registered at all (`_warn_on_missing_handlers` in
  `langgraph_api/auth/custom.py`; the comment says it would be too noisy). An
  authenticate-only app is fine for one tenant. For several tenants it is a
  leak, and the source cannot tell which you are.
- A quiet startup log is therefore not evidence of isolation. A two-user test
  is: sign in as B and try to read what A saved.

## A handler that exists and still does not run: CVE-2026-104873

[CVE-2026-104873](https://github.com/langchain-ai/langgraph/security/advisories/GHSA-fvww-7h3r-vfhp)
is not our finding: the advisory credits its reporter, and the LangGraph
maintainers fixed it. `langgraph-sdk` 0.1.45 to
0.4.3 ignored the `actions=` argument of the resource decorators, so
`@auth.on.threads(actions=["create"])` registered its handler for every thread
action. Fixed in 0.4.4.

The sample app's `actions` setup is that case: a permissive create-only handler
plus the `safe` rules for everything else.
`integration/langgraph/cve_2026_104873_actions.py` runs the two-user test
against it (`langgraph-api` 0.13.8 and `langgraph` 1.2.13 in both rows):

| `langgraph-sdk` | Startup warning | Two-user result |
|---|---|---|
| 0.4.3 (affected) | none | leak on `thread_get`, `thread_state`, `thread_history` |
| 0.4.4 (fixed) | none | OK |
| 0.4.14 with `langgraph-api` 0.19.3 | none | OK |

The app's source is the same in all three rows. A source scan, or the startup
warning, sees a global handler and reports nothing. Only a live read as a
second user tells the rows apart.

## Checked, and not turned into a test path

[langgraph#9342](https://github.com/langchain-ai/langgraph/issues/9342)
(reported by Xingtao Zou, Huazhong University of Science and Technology (HUST);
his finding, not ours) describes what happens when
an `@auth.on.store` search handler returns a row filter and the client sends a
filter too: the server joins them under a top-level `$and` that no Store
backend understands.

We ran that setup on `langgraph-api` 0.13.8, 0.19.3 and 0.20.0rc5 with ordinary data
(two users, one item each in a shared namespace, in-memory store):

| Search by B | What B gets |
|---|---|
| no client filter, or an empty one | B's own item only |
| any non-empty client filter | nothing, not even B's own item |

So with ordinary data this fails closed: a broken search, not a cross-user
read. The wrong-row case in the issue needs an item that carries a field
literally named `$and`. A two-user test of real data has no honest way to
assert that, so no path was added. If a backend ever starts treating the
unknown `$and` as "match everything", the existing Store search paths would
not catch it either, because they send no client filter. That is a known gap.

The server test above used the in-memory store only. To see whether another
backend behaves differently, we also gave the same composed filter straight to
three Store backends, with no server in between (`langgraph-checkpoint` 4.3.2,
`langgraph-checkpoint-sqlite` 3.1.3, `langgraph-checkpoint-postgres` 3.2.1 on
PostgreSQL 16). Four ordinary rows, two per user, and eleven client filters:
plain values, operators, a nested value, a list value, and an attempt to ask
for the other user's rows.

| Search by B | In-memory | SQLite | Postgres |
|---|---|---|---|
| no client filter, or an empty one | B's own rows | B's own rows | B's own rows |
| any non-empty client filter (9 kinds) | nothing | error | nothing |

No backend returned a row that belonged to the other user. This matches the
table in the issue. It is a check of the Store libraries, not of a server
running on Postgres, and it says nothing about data that is not ordinary.

## Limits

- One sample app, the dev server, the in-memory runtime. Not the hosted
  platform, and not a server backed by Postgres.
- Five `langgraph-api` versions, not every release.
- The warning's exact wording may change; the gate matches one phrase of it.

## Run it yourself

```bash
pip install "langgraph-cli[inmem]"
mkdir -p /tmp/st-gate
LANGGRAPH_BIN=$(which langgraph) ST_GATE_SCRATCH=/tmp/st-gate \
  python3 integration/langgraph/startup_warning_gate.py
```

It exits 0 when the three setups behave as in the 0.19.3 row, and 1 when any
differs, which means the server changed.

The issue 9342 server test runs the same way:

```bash
LANGGRAPH_BIN=$(which langgraph) ST_GATE_SCRATCH=/tmp/st-gate \
  python3 integration/langgraph/issue_9342_store_filter.py
```

It exits 0 while a search with a client filter still returns nothing, and 1
when that changes: either the two filters are now combined properly, or a
search returned a row that belongs to the other user.
