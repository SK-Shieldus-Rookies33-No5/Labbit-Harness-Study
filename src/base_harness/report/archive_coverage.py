"""Evidence ledger for a single detached review. Inputs are host-projected observations."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from dataclasses import astuple, dataclass
from urllib.parse import urlsplit

KINDS = {"page_route", "form_action", "api_endpoint"}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "UNKNOWN"}
DISPOSITIONS = ("checked", "out_of_scope", "non_applicable")
VARIABLE = re.compile(
    r"(?:[0-9]+|[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|"
    r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})"
)


def path_template(url, *, declared=None, variable_positions=()):
    """Positions are one-based within a slash-rooted path and require schema knowledge."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if declared:
        template = declared.split("/")
        segments = path.split("/")
        if not declared.startswith("/") or len(template) != len(segments):
            raise ValueError("template does not match the observed path")
        for index, (part, actual) in enumerate(zip(template, segments, strict=True)):
            if re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]*\}", part) and actual:
                segments[index] = "{id}"
            elif part != actual or "{" in part or "}" in part:
                raise ValueError("template does not match the observed path")
        path = "/".join(segments)
    else:
        segments = path.split("/")
        for pos in variable_positions:
            if 0 < pos < len(segments) and VARIABLE.fullmatch(segments[pos]):
                segments[pos] = "{id}"
        path = "/".join(segments)
    route = parts.fragment.removeprefix("!")
    if route.startswith("/") and not route.startswith("//"):
        path += "#/" + route[1:].partition("?")[0]
    return path


@dataclass(frozen=True)
class Node:
    run_id: str
    revision: int
    auth_context_partition: str
    origin: str
    kind: str
    method: str
    path_template: str


@dataclass(frozen=True)
class Observation:
    node: Node
    seq: int
    event: str
    location: str
    status: int | None = None
    digest: str = ""
    parameters: tuple[str, ...] = ()
    authority: str = ""
    reason: str = ""
    query_names: tuple[str, ...] = ()


class Projection:
    def __init__(self, db: sqlite3.Connection):
        self.db = db
        db.executescript("""
            CREATE TABLE IF NOT EXISTS node(
                id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, revision INTEGER NOT NULL,
                auth_context_partition TEXT NOT NULL, origin TEXT NOT NULL, kind TEXT NOT NULL,
                method TEXT NOT NULL, path_template TEXT NOT NULL,
                UNIQUE(run_id,revision,auth_context_partition,origin,kind,method,path_template));
            CREATE TABLE IF NOT EXISTS observation(
                node INTEGER NOT NULL REFERENCES node, seq INTEGER NOT NULL, event TEXT NOT NULL,
                location TEXT NOT NULL, status INTEGER, digest TEXT NOT NULL,
                parameters TEXT NOT NULL,
                authority TEXT NOT NULL, reason TEXT NOT NULL,
                PRIMARY KEY(node,seq,event,location));
            CREATE VIEW IF NOT EXISTS coverage AS
            WITH facts AS (
                SELECT node.*, count(*) AS observations,
                       max(event='checked') AS checked, max(event='out_of_scope') AS out_of_scope,
                       max(event='non_applicable') AS non_applicable,
                       max(CASE WHEN event='blocked' THEN seq END) AS last_block,
                       max(CASE WHEN event='visited' THEN seq END) AS last_visit
                FROM node JOIN observation ON node.id=observation.node GROUP BY node.id)
            SELECT facts.*, checked + out_of_scope + non_applicable > 1 AS mixed_dispositions,
                   CASE
                WHEN checked OR out_of_scope OR non_applicable THEN 'assessed'
                WHEN last_block IS NOT NULL AND (last_visit IS NULL OR last_block>=last_visit)
                    THEN 'blocked'
                WHEN last_visit IS NOT NULL THEN 'visited'
                ELSE 'discovered' END AS state FROM facts;
        """)

    def record(self, observations):
        self.db.execute("SAVEPOINT archive_observations")
        try:
            for obs in observations:
                node = obs.node
                if (
                    node.kind not in KINDS
                    or node.method not in METHODS
                    or not re.fullmatch(
                        r"anonymous|unknown|cr1-[0-9a-f]{32}", node.auth_context_partition
                    )
                    or obs.event not in {"discovered", "visited", "blocked", *DISPOSITIONS}
                ):
                    raise ValueError("invalid coverage observation")
                if obs.event in {"out_of_scope", "non_applicable"} and not (
                    obs.authority and obs.reason
                ):
                    raise ValueError("a disposition requires a reason and authority")
                if obs.event == "visited" and (
                    type(obs.status) is not int or not 200 <= obs.status < 300
                ):
                    raise ValueError("a baseline requires a successful response")
                key = astuple(node)
                self.db.execute(
                    "INSERT INTO node VALUES(NULL,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", key
                )
                (row_id,) = self.db.execute(
                    "SELECT id FROM node WHERE (run_id,revision,auth_context_partition,origin,"
                    "kind,method,path_template)=(?,?,?,?,?,?,?)",
                    key,
                ).fetchone()
                identity = (row_id, obs.seq, obs.event, obs.location)
                payload = (
                    obs.status,
                    obs.digest,
                    json.dumps(
                        {"form": sorted(set(obs.parameters)), "query": sorted(set(obs.query_names))}
                    ),
                    obs.authority,
                    obs.reason,
                )
                cur = self.db.execute(
                    "INSERT INTO observation VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                    identity + payload,
                )
                if (
                    not cur.rowcount
                    and self.db.execute(
                        "SELECT status,digest,parameters,authority,reason FROM observation WHERE "
                        "(node,seq,event,location)=(?,?,?,?)",
                        identity,
                    ).fetchone()
                    != payload
                ):
                    raise ValueError("conflicting evidence at the same source location")

        except BaseException:
            self.db.execute("ROLLBACK TO archive_observations")
            raise
        finally:
            self.db.execute("RELEASE archive_observations")

    def summary(self):
        rows = self.db.execute(
            "SELECT state,auth_context_partition,observations,checked,out_of_scope,non_applicable,"
            "last_block FROM coverage"
        )
        return summarize(rows)

    def render(self, stop_reason, skipped: Counter):
        result = self.summary()
        result.update(
            scope="observed archive inventory",
            stop_reason=stop_reason,
            evidence="available" if result["observations"] else "no usable evidence",
            skipped=dict(skipped),
        )
        return (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()


def summarize(rows):
    """Fold disjoint node states and overlapping evidence counts without side effects."""
    states = dict.fromkeys(("discovered", "visited", "assessed", "blocked"), 0)
    counts = dict.fromkeys((*DISPOSITIONS, "blocked", "unknown_context"), 0)
    observations = 0
    for state, context, n, checked, excluded, na, block in rows:
        observations += n
        states[state] += 1
        counts["checked"] += checked
        counts["out_of_scope"] += excluded
        counts["non_applicable"] += na
        counts["blocked"] += block is not None
        counts["unknown_context"] += context == "unknown"
    return {"states": states, "counts": counts, "observations": observations}
