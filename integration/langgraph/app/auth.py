"""Sample auth for a local LangGraph dev server. Three fixed test users.

``ali`` exists so that two ids are string-prefix siblings (``ali`` / ``alice``),
which the Store namespace-boundary check needs. ``EDGE_TOKENS`` are more test
users whose ids are awkward relatives of ``alice`` (a ``.`` or another separator
inside the id, a wildcard character, letter case, whitespace), for the probe's
awkward-id cases. They are ordinary users: each has its own token and may only
touch namespaces that start with its own id.

ST_SPIKE_MODE=leaky : authenticates callers but adds NO resource authorization
                      (the framework default when no @auth.on handler exists).
ST_SPIKE_MODE=partial : owner filter on threads only (``@auth.on.threads``); every
                      other resource, the Store included, has no handler. Used by
                      ``startup_warning_gate.py`` as the setup the server warns about.
ST_SPIKE_MODE=actions : a permissive handler meant for thread creation only
                      (``@auth.on.threads(actions=["create"])``) plus the same owner
                      filter and Store rule as ``safe`` for everything else. Correct
                      on langgraph-sdk 0.4.4 and later. On 0.1.45 to 0.4.3 the
                      ``actions=`` argument was ignored (CVE-2026-104873), so the
                      permissive handler also answered thread reads and searches.
                      Used by ``cve_2026_104873_actions.py``.
ST_SPIKE_MODE=rowfilter : the owner filter on threads/runs, and a Store handler that
                      stamps the owner on a put and answers a search with a row
                      filter (``{"owner": {"$eq": <caller>}}``), so two users can
                      share one namespace. Used by ``issue_9342_store_filter.py``.
ST_SPIKE_MODE=safe  : owner filter on threads/runs, and Store access limited to
                      namespaces that start with the caller's own identity.
"""
import os
from langgraph_sdk import Auth

MODE = os.environ.get("ST_SPIKE_MODE", "leaky")
TOKENS = {"tok-alice": "alice", "tok-bob": "bob", "tok-ali": "ali"}
EDGE_TOKENS = {
    # dot: against alice's namespace ("alice", "notes"), and the pair acme / acme.alice
    "tok-dot": "alice.notes", "tok-dot-sibling": "alice.no",
    "tok-acme": "acme", "tok-acme-alice": "acme.alice",
    # separator: the same two shapes with ":", "/" and "|"
    "tok-sep-colon": "alice:notes", "tok-sep-slash": "alice/notes", "tok-sep-pipe": "alice|notes",
    "tok-team": "team", "tok-team-alice": "team:alice",
    # wildcard, case, whitespace
    "tok-wild-underscore": "al_ce", "tok-wild-percent": "al%", "tok-wild-star": "al*",
    "tok-case": "Alice",
    "tok-space-after": "alice ", "tok-space-before": " alice",
}
TOKENS.update(EDGE_TOKENS)

auth = Auth()


@auth.authenticate
async def authenticate(authorization: str | None) -> Auth.types.MinimalUserDict:
    token = (authorization or "").removeprefix("Bearer ").strip()
    user = TOKENS.get(token)
    if user is None:
        raise Auth.exceptions.HTTPException(status_code=401, detail="unknown token")
    return {"identity": user}


if MODE == "partial":

    @auth.on.threads
    async def threads_owner_only(ctx: Auth.types.AuthContext, value: dict):
        owner = {"owner": ctx.user.identity}
        value.setdefault("metadata", {}).update(owner)
        return owner


if MODE == "actions":

    @auth.on.threads(actions=["create"])
    async def anyone_may_create_a_thread(ctx: Auth.types.AuthContext, value: dict):
        # Stamps the owner and lets the create through. It returns no filter,
        # which is fine for a create and wrong for a read or a search.
        value.setdefault("metadata", {})["owner"] = ctx.user.identity
        return True


if MODE in ("safe", "actions"):

    @auth.on
    async def owner_only(ctx: Auth.types.AuthContext, value: dict):
        owner = {"owner": ctx.user.identity}
        value.setdefault("metadata", {}).update(owner)
        return owner

    @auth.on.store()
    async def own_namespace_only(ctx: Auth.types.AuthContext, value: dict):
        namespace = tuple(value.get("namespace") or ())
        if not namespace or namespace[0] != ctx.user.identity:
            raise Auth.exceptions.HTTPException(status_code=403, detail="not your namespace")


if MODE == "rowfilter":

    @auth.on
    async def owner_only_rows(ctx: Auth.types.AuthContext, value: dict):
        owner = {"owner": ctx.user.identity}
        value.setdefault("metadata", {}).update(owner)
        return owner

    @auth.on.store()
    async def own_rows_only(ctx: Auth.types.AuthContext, value: dict):
        me = ctx.user.identity
        if ctx.action == "put":
            value["value"]["owner"] = me
            return True
        if ctx.action == "search":
            return {"owner": {"$eq": me}}
        return False
