"""Load worker profiles and their ordered skill instructions from repository files."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from base_harness.prompts import (
    LEGACY_FULL,
    PromptError,
    normalize_prompt_layers,
    prompts_root,
    worker_layer_sources,
)
from base_harness.redaction import private_metadata_is_sensitive
from base_harness.text_tools import TextTool
from base_harness.types import REVIEW_PROFILE_ID, WORKER_PROFILE_ID_RE

_SOURCE_ROOT = Path(__file__).resolve().parents[2]
ROOT = (
    _SOURCE_ROOT
    if (_SOURCE_ROOT / "profiles" / "workers").is_dir()
    else Path(__file__).resolve().parent / "_assets"
)
# Kept as `_ID`: ui_jobs reads `worker_profiles._ID` directly.
_ID = WORKER_PROFILE_ID_RE

# BOLA pin/seed tools that succeed only inside the stage the planner harness opened and
# stamped onto one candidate-bound intent (planning `_DISCOVERY_STAGE_TOOLS` and
# `_LIST_COLLECTION_TOOLS`). Outside it every call ends `stage_not_open` or
# `candidate_not_selected`, so a profile-derived tool set never offers them; a stamped set
# (non-empty requested tools) still does. Their own host checks are unchanged.
STAGE_STAMPED_TOOLS = frozenset({
    "bola_pin_account_list",
    "bola_seed_account_list",
    "bola_seed_account_detail",
    "bola_seed_account_transactions",
    "bola_seed_inquiry_list",
    "bola_pin_inquiry_family",
})


@dataclass(frozen=True, slots=True)
class SelectionCard:
    purpose: str
    deliverable: str
    prerequisites: str
    not_for: str


@dataclass(frozen=True, slots=True)
class WorkerGroupDefinition:
    """One task-nature group (`profiles/groups/<id>.json`): a UI/routing label for leaves.

    A group grants nothing: tools, skills and prompts stay on the leaf profiles. It only names
    a family of leaves so the UI can list them together and an experiment can route every
    selected leaf of the group to one provider (`group:<id>` in worker_profile_provider_files).
    """

    id: str
    title: str
    description: str
    display_order: int
    suggested_tier: str | None
    source: Path


@dataclass(frozen=True, slots=True)
class WorkerProfileDefinition:
    id: str
    allowed_tools: tuple[str, ...] | None
    skill_paths: tuple[str, ...]
    source: Path
    selection: SelectionCard | None = None
    private_tools: tuple[str, ...] = ()
    # Worker prompt layers in canonical order; None means legacy_full (DEFAULT_SYSTEM_PROMPT).
    prompt_layers: tuple[str, ...] | None = None
    # Task-nature group id (profiles/groups/<id>.json); None for an ungrouped leaf.
    group: str | None = None

    def tools_for(self, task_tools: tuple[str, ...]) -> tuple[str, ...]:
        if self.allowed_tools is None:
            return task_tools
        return tuple(name for name in task_tools if name in self.allowed_tools)

    def resolve_tools(
        self, requested_tools: tuple[str, ...], available: Iterable[str]
    ) -> tuple[str, ...]:
        """Public tools a worker of this profile gets in a run with `available` registered.

        Empty `requested_tools` (the planner path: the planner never selects tools) derives
        the profile's `allowed_tools` intersected with the registry, in profile order; an
        unrestricted profile gets every available name. Either derived set leaves out
        `STAGE_STAMPED_TOOLS`. Non-empty `requested_tools` (harness-stamped narrowing, or
        direct callers) is intersected with both.
        """
        available_names = tuple(available)
        available_set = set(available_names)
        if requested_tools:
            return tuple(name for name in self.tools_for(requested_tools) if name in available_set)
        derived = available_names if self.allowed_tools is None else tuple(
            name for name in self.allowed_tools if name in available_set
        )
        return tuple(name for name in derived if name not in STAGE_STAMPED_TOOLS)


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    profiles: Mapping[str, WorkerProfileDefinition]
    tools: Mapping[str, TextTool]
    digest: str
    # Relative path ("skills/..." or "prompts/...") -> SHA-256 of the bytes folded into digest.
    prompt_assets: Mapping[str, str] = MappingProxyType({})
    # Task-nature groups by id (profiles/groups/*.json); empty when the directory is absent.
    groups: Mapping[str, WorkerGroupDefinition] = MappingProxyType({})

    def groups_in_order(self) -> tuple[WorkerGroupDefinition, ...]:
        return tuple(sorted(self.groups.values(), key=lambda g: (g.display_order, g.id)))

    def group_members(self, group_id: str) -> tuple[str, ...]:
        """Leaf profile ids of one group (sorted); empty for an unknown group."""
        return tuple(sorted(p.id for p in self.profiles.values() if p.group == group_id))


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _reject_constant(_):
    raise ValueError("non-finite JSON constant")


def _files(directory, digest, *, bounded=False, root=None):
    root = ROOT if root is None else root
    base = root / directory
    if base.resolve() != root.resolve() / directory:
        raise ValueError(f"{base}: outside fixed capability directory")
    for path in sorted(base.glob("*.json")):
        try:
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(base.resolve()) or not resolved.is_file():
                raise ValueError("not a file inside capability directory")
            with resolved.open("rb") as stream:
                raw = stream.read(16385) if bounded else stream.read()
            if bounded and len(raw) > 16384:
                raise ValueError("manifest exceeds 16 KiB")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                              parse_constant=_reject_constant)
        except (OSError, ValueError, RecursionError, RuntimeError) as exc:
            raise ValueError(f"{path}: invalid capability file: {exc}") from exc
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(len(raw).to_bytes(8, "big") + raw)
        yield path, data


_GROUP_KEYS = frozenset(
    {"schema_version", "id", "title", "description", "display_order", "suggested_tier"}
)
_GROUP_REQUIRED = _GROUP_KEYS - {"suggested_tier"}


def _load_groups(root: Path, digest) -> dict[str, WorkerGroupDefinition]:
    """Parse `profiles/groups/*.json`; a root without that directory has no groups."""
    if not (root / "profiles" / "groups").is_dir():
        return {}
    groups: dict[str, WorkerGroupDefinition] = {}
    for path, data in _files("profiles/groups", digest, bounded=True, root=root):
        if not isinstance(data, dict):
            raise ValueError(f"{path}: group must be an object")
        missing, unknown = _GROUP_REQUIRED - set(data), set(data) - _GROUP_KEYS
        if missing or unknown:
            raise ValueError(f"{path}: missing {sorted(missing)}, unknown {sorted(unknown)}")
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ValueError(f"{path}: schema_version must be 1")
        group_id = data["id"]
        if not isinstance(group_id, str) or not _ID.fullmatch(group_id):
            raise ValueError(f"{path}: invalid group id {group_id!r}")
        if path.stem != group_id:
            raise ValueError(f"{path}: group id {group_id!r} must match the file name")
        if group_id in groups:
            raise ValueError(f"{path}: duplicate group id {group_id!r}")
        for key in ("title", "description"):
            value = data[key]
            if not isinstance(value, str) or not value.strip() or len(value) > 320:
                raise ValueError(f"{path}: {key} must be a short nonempty text")
        order = data["display_order"]
        if type(order) is not int or not 0 <= order <= 10_000:
            raise ValueError(f"{path}: display_order must be an integer 0..10000")
        tier = data.get("suggested_tier")
        if tier is not None and (not isinstance(tier, str) or not _ID.fullmatch(tier)):
            raise ValueError(f"{path}: suggested_tier must be null or a short id")
        groups[group_id] = WorkerGroupDefinition(
            group_id, data["title"], data["description"], order, tier, path
        )
    return groups


def load_snapshot(*, root: Path | None = None) -> CapabilitySnapshot:
    root = ROOT if root is None else root
    digest = hashlib.sha256()
    skill_root = root / "skills"
    groups = _load_groups(root, digest)
    profiles: dict[str, WorkerProfileDefinition] = {}
    for path, data in _files("profiles/workers", digest, root=root):
        if not isinstance(data, dict):
            raise ValueError(f"{path}: profile must be an object")
        required = {"schema_version", "id", "allowed_tools", "skill_paths"}
        unknown = set(data) - required - {"selection", "private_tools", "prompt_layers", "group"}
        if required - set(data) or unknown:
            raise ValueError(
                f"{path}: missing {sorted(required - set(data))}, unknown {sorted(unknown)}"
            )
        profile_id = data["id"]
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ValueError(f"{path}: schema_version must be 1")
        if not isinstance(profile_id, str) or not _ID.fullmatch(profile_id):
            raise ValueError(f"{path}: invalid id {profile_id!r}")
        if profile_id == REVIEW_PROFILE_ID:
            raise ValueError(f"{path}: profile id reserved for private retrospective review")
        if profile_id in profiles:
            raise ValueError(
                f"{path}: duplicate id {profile_id!r} (also {profiles[profile_id].source})"
            )
        if profile_id in groups:
            raise ValueError(
                f"{path}: profile id {profile_id!r} collides with group {groups[profile_id].source}"
            )
        group = data.get("group")
        if group is not None and (not isinstance(group, str) or group not in groups):
            raise ValueError(f"{path}: unknown group {group!r}; known: {sorted(groups)}")
        tools = data["allowed_tools"]
        if tools is not None and (
            not isinstance(tools, list)
            or any(not isinstance(x, str) or not x for x in tools)
            or len(set(tools)) != len(tools)
        ):
            raise ValueError(
                f"{path}: allowed_tools must be null or a list of unique nonempty strings"
            )
        paths = data["skill_paths"]
        if not isinstance(paths, list):
            raise ValueError(f"{path}: skill_paths must be a list")
        seen: set[Path] = set()
        for index, raw in enumerate(paths):
            if not isinstance(raw, str) or not raw or Path(raw).is_absolute():
                raise ValueError(f"{path}: skill_paths[{index}] {raw!r}: expected relative path")
            normalized = (skill_root / raw).resolve()
            if normalized in seen:
                raise ValueError(f"{path}: duplicate skill_paths[{index}] {raw!r}")
            seen.add(normalized)
            if not normalized.is_relative_to(skill_root.resolve()) or not normalized.is_file():
                raise ValueError(
                    f"{path}: skill_paths[{index}] {raw!r}: missing or outside skills root"
                )
        card = None
        if "selection" in data:
            item = data["selection"]
            if (
                not isinstance(item, dict)
                or set(item) != {"purpose", "deliverable", "prerequisites", "not_for"}
                or any(
                    not isinstance(v, str) or not v.strip() or len(v) > 320 for v in item.values()
                )
            ):
                raise ValueError(
                    f"{path}: selection requires four short texts "
                    "(purpose, deliverable, prerequisites, not_for)"
                )
            card = SelectionCard(**item)
        private = data.get("private_tools", [])
        if (not isinstance(private, list) or any(not isinstance(i, str) for i in private)
                or len(set(private)) != len(private)):
            raise ValueError(f"{path}: invalid private_tools")
        layers = None
        if "prompt_layers" in data:
            if data["prompt_layers"] is None:
                raise ValueError(f"{path}: prompt_layers must be {LEGACY_FULL!r} or a list")
            try:
                layers = normalize_prompt_layers(data["prompt_layers"])
            except PromptError as exc:
                raise ValueError(f"{path}: invalid prompt_layers: {exc}") from exc
            if layers is not None and profile_id in ("general", REVIEW_PROFILE_ID):
                raise ValueError(f"{path}: prompt_layers list is not allowed for {profile_id!r}")
        profiles[profile_id] = WorkerProfileDefinition(
            profile_id, None if tools is None else tuple(tools), tuple(paths), path, card,
            tuple(private), layers, group,
        )
    manifests = {}
    for path, data in _files("text_tools", digest, bounded=True, root=root):
        try:
            tool = TextTool.parse(data)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        if private_metadata_is_sensitive(tool.description):
            raise ValueError(f"{path}: invalid text tool description")
        if tool.id in manifests:
            raise ValueError(f"{path}: duplicate tool id")
        for name in tool.eligible_profiles:
            p = profiles.get(name)
            if (p is None or name in ("general", REVIEW_PROFILE_ID)
                    or p.allowed_tools != () or p.selection is None):
                raise ValueError(f"{path}: invalid eligible profile {name!r}")
        manifests[tool.id] = tool
    for p in profiles.values():
        for name in p.private_tools:
            if name not in manifests or p.id not in manifests[name].eligible_profiles:
                raise ValueError(f"{p.source}: ineligible or unknown private_tools id {name!r}")
    assets = _prompt_assets(root, profiles.values(), digest)
    return CapabilitySnapshot(
        MappingProxyType(profiles), MappingProxyType(manifests), digest.hexdigest(),
        MappingProxyType(assets), MappingProxyType(groups),
    )


def skill_asset_key(skill_root: Path, raw: str) -> str:
    """Stable `prompt_assets` key for one profile skill path."""
    relative = (skill_root / raw).resolve().relative_to(skill_root.resolve())
    return "skills/" + relative.as_posix()


def _prompt_assets(root, profiles, digest) -> dict[str, str]:
    """Fold referenced skill and worker prompt bytes into `digest`; return per-file hashes."""
    skill_root = root / "skills"
    skills = {skill_asset_key(skill_root, raw): skill_root / raw
              for profile in profiles for raw in profile.skill_paths}
    prompt_dir = root / "prompts" if (root / "prompts").is_dir() else prompts_root()
    names = set(worker_layer_sources(LEGACY_FULL, prompts_dir=prompt_dir))
    names.update(worker_layer_sources(("base",), prompts_dir=prompt_dir))
    for profile in profiles:
        names.update(worker_layer_sources(profile.prompt_layers, prompts_dir=prompt_dir))
    entries = [(b"skill", key, path) for key, path in sorted(skills.items())]
    entries += [(b"prompt", f"prompts/{name}", prompt_dir / name) for name in sorted(names)]
    assets: dict[str, str] = {}
    for kind, key, path in entries:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"{path}: cannot read capability asset: {exc}") from exc
        digest.update(kind + b"\0" + key.encode() + b"\0")
        digest.update(len(raw).to_bytes(8, "big") + raw)
        assets[key] = hashlib.sha256(raw).hexdigest()
    return assets


def profile_disallowed_tools(
    profile: WorkerProfileDefinition, tools: tuple[str, ...] | list[str]
) -> tuple[str, ...]:
    """Assigned tools the profile would silently drop in `tools_for`."""
    if profile.allowed_tools is None:
        return ()
    return tuple(name for name in tools if name not in profile.allowed_tools)


def effective_tools(
    profile: WorkerProfileDefinition | None,
    intent_tools: tuple[str, ...],
    available: Iterable[str],
) -> tuple[str, ...]:
    """The public tools an intent's worker actually receives (planner, engine and app share it).

    Harness-stamped `intent_tools` narrow the profile; empty `intent_tools` mean the whole
    profile intersected with the registry. Private text tools are not public tools and are
    never included. An unknown profile yields no tools.
    """
    if profile is None:
        return ()
    return profile.resolve_tools(tuple(intent_tools), available)


def tool_free(profile: WorkerProfileDefinition) -> bool:
    """A profile whose worker has neither public nor private tools (max_tool_calls must be 0)."""
    return profile.allowed_tools == () and not profile.private_tools


def disallowed_tools_message(
    subject: str, profile: WorkerProfileDefinition, disallowed: tuple[str, ...]
) -> str:
    """Rejection for a one-shot plan task listing tools its profile does not allow.

    The iterative planner never selects tools, so this message is only reachable from the
    one-shot `Planner.parse` path, whose schema still carries per-task tools.
    """
    allowed = ", ".join(profile.allowed_tools or ()) or "none (tools=[])"
    return (
        f"{subject}: tools not allowed by profile {profile.id}: {', '.join(disallowed)}. "
        f"Profile {profile.id} allows only: {allowed}. Remove those tools, move that work to "
        "a profile that allows them, or use profile general for work no specialist "
        "profile covers."
    )


def load_profiles() -> dict[str, WorkerProfileDefinition]:
    return dict(load_snapshot().profiles)


# Specialist profile and the deterministic verifier tools whose verdicts report_finding defers to.
# A tool listed here is a verifier producer (verdict_tiers.VERIFIER_TOOLS): its PASS/FAIL is
# specialist_verifier only under the loop's attestation of that exact call, and is otherwise
# VERIFIER_OUTCOME_UNATTESTED. A deterministic verifier missing here is read as a
# model-directed rule, so its attested outcome in a reserved family is VERIFIER_REQUIRED
# (BUG-24). Every program-owned XSS verdict tool of profiles/workers/xss_proof.json belongs in
# the "xss" set (tests/test_verdict_tiers.py checks the profile against it).
VERIFIER_GATES: Mapping[str, tuple[str, frozenset[str]]] = MappingProxyType({
    "sqli": ("sqli_proof", frozenset({"sqli_verify", "blind_sqli_verify"})),
    "bola": ("bola_idor", frozenset({"bola_verify_case"})),
    "xss": (
        "xss_proof",
        frozenset({
            "xss_verify_reflected",
            "xss_verify_dom",
            "xss_verify_stored",
            "xss_verify_stored_generic",
            "xss_verify_admin_stored",
            "xss_api_spa_verify",
            # Also a HOST_VERIFIER_TOOLS binding (XSS_STORED_FLOW_TOOL below): the binding
            # decides its attestation and checks; listing it here only gates the family.
            "xss_verify_stored_flow",
        }),
    ),
    "file_download": (
        "file_download_proof",
        # ENH-05: the one-call facade grades with the same verifier; the loop attests it
        # (VerifiedFileDownloadExecution) and settlement re-checks its host-sent chain.
        frozenset({"file_download_verify", "file_download_verify_flow"}),
    ),
})
# The one-call observed-download verifier of the file_download_proof profile (ENH-05). Not a
# HOST_VERIFIER_TOOLS binding: its proof is the file-download execution record, whose first
# capture is the worker's own observed GET.
FILE_DOWNLOAD_FLOW_TOOL = "file_download_verify_flow"

# Operator-configured private scanner of the sqli_proof profile. It is not a gate tool: it never
# decides whether report_finding is restricted, and a profile cannot list it. Its PASS/FAIL is a
# specialist verifier outcome only under the loop's host attestation of that exact call
# (types.HostVerifierAttestation), which engine finalization checks again; the name alone earns
# nothing.
SQLMAP_SCAN_TOOL = "sqlmap_sqli_scan"
PRIVATE_VERIFIER_TOOLS: Mapping[str, tuple[str, frozenset[str]]] = MappingProxyType({
    "sqli": ("sqli_proof", frozenset({SQLMAP_SCAN_TOOL})),
})
PENTEST_ORACLE_TOOL = "pentest_oracle"
# The one-call stored XSS host verifier of the xss_proof profile. Unlike the two private tools
# it is a run-registry tool the profile lists; like them its PASS/FAIL counts only under the
# loop's host attestation of that exact call.
XSS_STORED_FLOW_TOOL = "xss_verify_stored_flow"
# Coverage Unlock (docs/engineering/coverage-unlock-rfc.md, D1): two host verifier bindings and
# no VERIFIER_GATES family. Tool names and check strings are report contracts. ENH-10: one
# host-sent read graded by the host, served to `general`. ENH-09: host-side credential
# tampering, bound to `auth_tamper` and also served to `general` (Iter52 Track B: a safe
# one-call host verifier, graded by the host whatever profile dispatched it).
PASSIVE_HTTP_VERIFY_TOOL = "passive_http_verify"
PASSIVE_HTTP_CHECKS = frozenset({
    "missing_hsts",
    "missing_csp",
    "missing_x_content_type_options",
    "missing_clickjacking_protection",
    "cors_credentialed_origin_reflection",
    "cookie_missing_httponly",
    "cookie_missing_secure",
    "cookie_missing_samesite",
    "debug_stack_trace_disclosure",
    "credential_value_disclosure",
})
AUTH_TOKEN_TAMPER_TOOL = "auth_token_tamper_verify"
AUTH_TAMPER_PROFILE_ID = "auth_tamper"
AUTH_TOKEN_TAMPER_CHECKS = frozenset({
    "jwt_signature_validation",
    "jwt_claim_integrity",
    "session_cookie_integrity",
})


@dataclass(frozen=True, slots=True)
class HostVerifierBinding:
    """One host verifier tool whose PASS/FAIL the loop may attest (HostVerifierAttestation)."""

    tool: str
    # The owning profile (planner guidance and experiment validation name it).
    profile_id: str
    checks: frozenset[str]  # the Finding.check values it may decide (exact match)
    # Other profiles the host also serves this tool to. Only a one-call verifier whose verdict
    # the host grades on its own (no model-built proof chain) may be shared; the attestation
    # (AgentLoop._attest_host_verifier) and settlement never read the dispatching profile.
    shared_profiles: frozenset[str] = frozenset()

    def serves(self, profile_id: str) -> bool:
        """Whether a worker of `profile_id` may receive this tool."""
        return profile_id == self.profile_id or profile_id in self.shared_profiles


# Tool name -> binding. The tool names and check strings are recorded in reports. A new oracle
# kind adds a check here and catalog data; the tool name stays `pentest_oracle`. Neither tool
# reserves a family (VerifierRequirements is unchanged).
HOST_VERIFIER_TOOLS: Mapping[str, HostVerifierBinding] = MappingProxyType({
    SQLMAP_SCAN_TOOL: HostVerifierBinding(SQLMAP_SCAN_TOOL, "sqli_proof", frozenset({"sqli"})),
    PENTEST_ORACLE_TOOL: HostVerifierBinding(
        PENTEST_ORACLE_TOOL,
        "pentest_oracle",
        frozenset({"sqli", "unescaped_reflection", "open_redirect", "ssti"}),
    ),
    XSS_STORED_FLOW_TOOL: HostVerifierBinding(
        XSS_STORED_FLOW_TOOL, "xss_proof", frozenset({"xss", "stored_xss"})
    ),
    PASSIVE_HTTP_VERIFY_TOOL: HostVerifierBinding(
        PASSIVE_HTTP_VERIFY_TOOL, "general", PASSIVE_HTTP_CHECKS
    ),
    AUTH_TOKEN_TAMPER_TOOL: HostVerifierBinding(
        AUTH_TOKEN_TAMPER_TOOL, AUTH_TAMPER_PROFILE_ID, AUTH_TOKEN_TAMPER_CHECKS,
        shared_profiles=frozenset({"general"}),
    ),
})
# The Coverage Unlock bindings above: served only to the profiles their binding serves
# (`HostVerifierBinding.serves`, app_worker `_task_tooling`), whatever a profile or task lists.
COVERAGE_VERIFIER_TOOLS = frozenset({PASSIVE_HTTP_VERIFY_TOOL, AUTH_TOKEN_TAMPER_TOOL})


@dataclass(frozen=True, slots=True)
class VerifierRequirements:
    """Which check families report_finding must restrict to REVIEW in one run.

    The default (every flag True) is the legacy behaviour of an unrestricted run.
    """

    sqli: bool = True
    bola: bool = True
    xss: bool = True
    file_download: bool = True


def verifier_requirements(
    profiles: Mapping[str, WorkerProfileDefinition] | None,
    registered: Iterable[str] | None = None,
) -> VerifierRequirements:
    """Require a deterministic verifier only when this run can dispatch one.

    `profiles` is the run's effective profile set; None (no selection) keeps every flag
    True. A family is gated when its specialist profile is active, or when any active profile
    is unrestricted or lists one of the family's verifier tools. `registered` is the run's
    tool registry: when given, a listed verifier tool counts only if the run registered it, so
    a profile that merely declares a verifier the run lacks (general's
    file_download_verify_flow without the host GET binding) gates nothing. None counts every
    listed tool (a caller whose registry registers every verifier its profiles list).
    """
    if profiles is None:
        return VerifierRequirements()
    available = None if registered is None else frozenset(registered)

    def active(profile_id: str, tools: frozenset[str]) -> bool:
        exposed = tools if available is None else tools & available
        return profile_id in profiles or any(
            p.allowed_tools is None or exposed.intersection(p.allowed_tools)
            for p in profiles.values()
        )

    return VerifierRequirements(
        **{family: active(pid, tools) for family, (pid, tools) in VERIFIER_GATES.items()}
    )


# Opt-in comparison arms (Iter67). An arm is never part of a default run (no run-level
# selection): its card stays out of the planner's profile list, so the default prompt and
# card list are unchanged. Selected on its own it is a valid run (no `general` required);
# selected next to `general` it is one more card.
STANDALONE_PROFILE_IDS = frozenset({"sandbox_only"})
# Sandbox-first profiles (Iter66/Iter80b) whose `code_sandbox(allow_network=true)` is their main
# way to reach the target: `run-plan` starts a recording proxy for any run selecting one, and
# with `--auto-approve-in-scope` lets their in-scope POSTs through it (Iter80c). The jobs
# server starts no proxy, so the UI marks these profiles and warns before a start.
SANDBOX_PROXY_PROFILE_IDS = frozenset({"sandbox_only", "sandbox_recon"})
OPT_IN_PROFILE_IDS = SANDBOX_PROXY_PROFILE_IDS
PRIMARY_RECON_PROFILE_IDS = frozenset({"general", "sandbox_recon"})


def is_standalone_selection(profile_ids: Iterable[str] | None) -> bool:
    """True for a run-level selection made only of opt-in comparison arms."""
    if profile_ids is None:
        return False
    selected = tuple(profile_ids)
    return bool(selected) and set(selected) <= STANDALONE_PROFILE_IDS


def default_snapshot(snapshot: CapabilitySnapshot) -> CapabilitySnapshot:
    """The profiles of a run with no selection: every profile except the opt-in arms."""
    if not OPT_IN_PROFILE_IDS.intersection(snapshot.profiles):
        return snapshot
    return replace(
        snapshot,
        profiles=MappingProxyType({
            pid: profile for pid, profile in snapshot.profiles.items()
            if pid not in OPT_IN_PROFILE_IDS
        }),
    )


def load_default_snapshot() -> CapabilitySnapshot:
    """`load_snapshot()` as a run with no profile selection sees it."""
    return default_snapshot(load_snapshot())


def restrict_snapshot(
    snapshot: CapabilitySnapshot, profile_ids: tuple[str, ...] | None
) -> CapabilitySnapshot:
    """Keep only the named profiles for one run; None keeps every default profile.

    None (no selection) leaves out the opt-in comparison arms (`STANDALONE_PROFILE_IDS`).
    The digest still identifies the capability files on disk, not this selection.
    """
    if profile_ids is None:
        return default_snapshot(snapshot)
    problem = profile_selection_problem(profile_ids, snapshot.profiles)
    if problem:
        raise ValueError(problem)
    return replace(
        snapshot,
        profiles=MappingProxyType(
            {pid: profile for pid, profile in snapshot.profiles.items() if pid in profile_ids}
        ),
    )


def profile_selection_problem(profile_ids: tuple[str, ...], known: Mapping[str, Any]) -> str:
    """Why this run-level profile selection cannot be used; empty when it can."""
    if not profile_ids:
        return "must list at least one profile"
    if len(set(profile_ids)) != len(profile_ids):
        return "must not repeat a profile"
    unknown = sorted(set(profile_ids) - set(known))
    if unknown:
        return f"unknown worker profile: {', '.join(unknown)}; known: {', '.join(sorted(known))}"
    if not (PRIMARY_RECON_PROFILE_IDS & set(profile_ids)) and not is_standalone_selection(
        profile_ids
    ):
        return (
            "must include general, the profile for work no specialist profile covers "
            f"(or select only comparison arms: {', '.join(sorted(STANDALONE_PROFILE_IDS))})"
        )
    return ""


def planner_profile_field(snapshot: CapabilitySnapshot) -> dict:
    profiles = snapshot.profiles
    return {
        "x-capability-digest": snapshot.digest,
        "enum": sorted(profiles),
        "description": (
            "For work on supplied material, choose the profile whose x-available_profiles "
            "card matches the intent's deliverable; use not_for to rule out neighbours. "
            "Select a specialist profile only when its prerequisites are met for this worker, "
            "and state the choice in the instructions. The profile supplies the worker's "
            "allowed tools and skill automatically; do not select tools per intent. Use "
            "max_tool_calls=0 for tool-free document profiles. A profile never grants HTTP "
            "approval. If prerequisites are missing, assign the work that supplies them or "
            "report the gap. Use general when no card matches."
        ),
        "x-available_profiles": [
            {"id": p.id, **asdict(p.selection)} for p in profiles.values() if p.selection
        ],
    }


GROUP_PROVIDER_PREFIX = "group:"


def expand_group_provider_files(
    declared: Mapping[str, Any],
    snapshot: CapabilitySnapshot,
    selected: Iterable[str] | None,
) -> dict[str, Any]:
    """Leaf-level provider routes from a declaration that may hold `group:<id>` keys.

    A `group:<id>` value is the default for every selected leaf of that group (every leaf of
    the group when `selected` is None); an explicit leaf key always wins. Raises ValueError
    for an unknown group id or a group with no active members. Leaf keys pass through
    unchanged (unknown leaves are reported by the existing run-time check).
    """
    chosen = None if selected is None else set(selected)
    leaves: dict[str, Any] = {}
    defaults: dict[str, Any] = {}
    for key, value in declared.items():
        if not key.startswith(GROUP_PROVIDER_PREFIX):
            leaves[key] = value
            continue
        group_id = key[len(GROUP_PROVIDER_PREFIX):]
        if group_id not in snapshot.groups:
            known = ", ".join(sorted(snapshot.groups)) or "none"
            raise ValueError(f"unknown worker group {group_id!r}; known: {known}")
        members = [
            leaf for leaf in snapshot.group_members(group_id) if chosen is None or leaf in chosen
        ]
        if not members:
            raise ValueError(f"{key}: has no active members in worker_profiles")
        defaults.update(dict.fromkeys(members, value))
    return {**defaults, **leaves}


def has_group_selector(selectors: Iterable[str]) -> bool:
    """Whether a `worker_profiles` declaration holds any `group:<id>` selector."""
    return any(item.startswith(GROUP_PROVIDER_PREFIX) for item in selectors)


def expand_worker_profile_selectors(
    selectors: Iterable[str], snapshot: CapabilitySnapshot
) -> tuple[str, ...]:
    """Leaf profile ids of a `worker_profiles` declaration that may hold `group:<id>` selectors.

    A `group:<id>` selector stands for every leaf of that group in catalog order
    (`CapabilitySnapshot.group_members`); a leaf id stands for itself. The result keeps the
    first occurrence of each leaf, in declaration order. Raises ValueError for an unknown group,
    an unknown leaf id, or a declaration that expands to no leaf at all (a group with no members
    contributes nothing on its own).
    """
    expanded: dict[str, None] = {}
    for item in selectors:
        if item.startswith(GROUP_PROVIDER_PREFIX):
            group_id = item[len(GROUP_PROVIDER_PREFIX):]
            if group_id not in snapshot.groups:
                known = ", ".join(sorted(snapshot.groups)) or "none"
                raise ValueError(f"unknown worker group {group_id!r}; known: {known}")
            for leaf in snapshot.group_members(group_id):
                expanded.setdefault(leaf, None)
            continue
        if item not in snapshot.profiles:
            raise ValueError(f"unknown worker profile id {item!r}")
        expanded.setdefault(item, None)
    if not expanded:
        raise ValueError("selects no worker profile (every selected group is empty)")
    return tuple(expanded)


def select_profile(profile_id: str) -> WorkerProfileDefinition:
    profiles = load_profiles()
    try:
        return profiles[profile_id]
    except KeyError as exc:
        raise ValueError(f"unknown worker profile id {profile_id!r}") from exc
