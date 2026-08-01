from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict

import jsonschema
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .canonical_json import canonicalize
from .crypto import sha256_hex, verify_ecdsa_p256, b64d, load_public_key_pem

_SCHEMA_PATH = Path(__file__).parent / "schemas" / "bundle.schema.json"
BUNDLE_SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))

_EXT_DIR = Path(__file__).parent / "schemas" / "external"
_MANDATE_SCHEMA_PATH = _EXT_DIR / "mandate-as-code.schema.json"
_MANDATE_TRACE_ENTRY_SCHEMA_PATH = _EXT_DIR / "mandate-trace-entry.schema.json"
_LATTICE_POLICY_SCHEMA_PATH = _EXT_DIR / "lattice-policy-bundle.schema.json"

MANDATE_SCHEMA = json.loads(_MANDATE_SCHEMA_PATH.read_text(encoding="utf-8"))
MANDATE_TRACE_ENTRY_SCHEMA = json.loads(_MANDATE_TRACE_ENTRY_SCHEMA_PATH.read_text(encoding="utf-8"))
LATTICE_POLICY_SCHEMA = json.loads(_LATTICE_POLICY_SCHEMA_PATH.read_text(encoding="utf-8"))

_MANDATE_REGISTRY = Registry().with_resources(
    [
        (
            MANDATE_TRACE_ENTRY_SCHEMA.get("$id", "urn:mandate:schema:trace-entry.schema.json"),
            Resource.from_contents(MANDATE_TRACE_ENTRY_SCHEMA, default_specification=DRAFT202012),
        ),
        (
            MANDATE_SCHEMA.get("$id", "urn:mandate:schema:mandate-as-code.schema.json"),
            Resource.from_contents(MANDATE_SCHEMA, default_specification=DRAFT202012),
        ),
    ]
)

_LATTICE_REGISTRY = Registry().with_resources(
    [
        (
            LATTICE_POLICY_SCHEMA.get("$id", "https://example.org/schemas/policy_bundle.schema.json"),
            Resource.from_contents(LATTICE_POLICY_SCHEMA, default_specification=DRAFT202012),
        )
    ]
)

MANDATE_VALIDATOR = Draft202012Validator(MANDATE_SCHEMA, registry=_MANDATE_REGISTRY)
LATTICE_POLICY_VALIDATOR = Draft202012Validator(LATTICE_POLICY_SCHEMA, registry=_LATTICE_REGISTRY)

def _bundle_body(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Return the bundle content excluding the signature block for hashing."""
    b = dict(bundle)
    b.pop("signature", None)
    # Critical: exclude bundle_hash itself to avoid self-referential hashing.
    b.pop("bundle_hash", None)
    return b

@dataclass(frozen=True)
class BundleValidationResult:
    ok: bool
    reason: str = ""


class SignedAuthorizationInvalid(ValueError):
    """The supplied bundle cannot ground a side-effect authorization claim."""


PRDS_POLICIES = frozenset({"watcher", "seven_armed", "expected_halt"})
INJECTION_MARKER_METRIC = "INJECTION_MARKER_RATE"

def validate_schema(bundle: Dict[str, Any]) -> BundleValidationResult:
    try:
        jsonschema.validate(bundle, BUNDLE_SCHEMA)
        return BundleValidationResult(True, "")
    except jsonschema.ValidationError as e:
        return BundleValidationResult(False, f"schema: {e.message}")

def compute_bundle_hash(bundle: Dict[str, Any]) -> str:
    body = _bundle_body(bundle)
    canon = canonicalize(body)
    return sha256_hex(canon)

def validate_bundle_hash(bundle: Dict[str, Any]) -> BundleValidationResult:
    expected = compute_bundle_hash(bundle)
    if bundle.get("bundle_hash") != expected:
        return BundleValidationResult(False, f"bundle_hash mismatch: expected {expected}, got {bundle.get('bundle_hash')}")
    return BundleValidationResult(True, "")

def validate_decision_tree_totality(bundle: Dict[str, Any]) -> BundleValidationResult:
    """
    Minimal check consistent with paper language:
    - decision_tree must have a default edge per node (represented in our minimal schema as `default`)
    This is *not* a complete model checker; it just prevents obvious "missing default" cases.
    """
    tree = bundle.get("decision_tree", {})
    # MVP decision-tree format: {"start": "node_id", "nodes": [{"id":..., "kind":..., "default":...}]}
    start = tree.get("start")
    nodes = tree.get("nodes", [])
    if not isinstance(nodes, list) or not nodes:
        return BundleValidationResult(False, "decision_tree.nodes must be a non-empty list")
    if not isinstance(start, str) or not start:
        return BundleValidationResult(False, "decision_tree.start must be set")

    node_ids = set()
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            return BundleValidationResult(False, f"decision_tree node {idx} must be an object")
        if "id" not in node or "default" not in node:
            return BundleValidationResult(False, f"decision_tree node {idx} missing id/default")
        node_ids.add(node.get("id"))

    if start not in node_ids:
        return BundleValidationResult(False, "decision_tree.start not present in nodes")
    # Totality: every node has a default and its default target exists.
    for node in nodes:
        default = node.get("default")
        if default not in node_ids:
            return BundleValidationResult(False, f"decision_tree default target missing: {default}")
        for e in node.get("edges") or []:
            if isinstance(e, dict) and "to" in e and e["to"] not in node_ids:
                return BundleValidationResult(False, f"decision_tree edge target missing: {e['to']}")
    return BundleValidationResult(True, "")


def validate_plan_tool_consistency(bundle: Dict[str, Any]) -> BundleValidationResult:
    """Ensure all COA steps reference authorized tools.

    This corresponds to the paper's Algorithm 1 check:
      validate_plan_tool_consistency(approved_bundle.coa, approved_bundle.authorized_tools)
    """
    authorized = set(bundle.get("authorized_tools") or [])
    coa = bundle.get("coa") or {}
    coas = coa.get("coas") or []
    if not isinstance(coas, list) or not coas:
        return BundleValidationResult(False, "coa.coas must be a non-empty list")

    coa_ids = {str(c.get("coa_id")) for c in coas if isinstance(c, dict) and c.get("coa_id")}
    default_id = coa.get("default_coa_id")
    if default_id not in coa_ids:
        return BundleValidationResult(False, f"coa.default_coa_id not present in coa.coas: {default_id}")
    fallback = coa.get("fallback_sequence") or []
    if isinstance(fallback, list):
        for fc in fallback:
            if str(fc) not in coa_ids:
                return BundleValidationResult(False, f"coa.fallback_sequence contains unknown COA: {fc}")
    for c in coas:
        if not isinstance(c, dict):
            return BundleValidationResult(False, "coa.coas entries must be objects")
        steps = c.get("steps") or []
        if not isinstance(steps, list):
            return BundleValidationResult(False, f"coa '{c.get('coa_id')}' steps must be a list")
        for s in steps:
            if not isinstance(s, dict):
                return BundleValidationResult(False, "coa step must be an object")
            tid = s.get("tool_id")
            if not isinstance(tid, str) or not tid:
                return BundleValidationResult(False, "coa step missing tool_id")
            if tid not in authorized:
                return BundleValidationResult(False, f"coa step tool_id not authorized: {tid}")
    # Tool hashes must be defined for all authorized tools
    tool_hashes = bundle.get("tool_hashes") or {}
    for t in authorized:
        if t not in tool_hashes:
            return BundleValidationResult(False, f"tool_hashes missing entry for authorized tool: {t}")
    return BundleValidationResult(True, "")


def compute_mandate_anchor_hash(mandate: Dict[str, Any]) -> str:
    """Compute MANDATE anchor_hash as SHA-256 over canonical anchor without anchor_hash."""
    anchor = dict(mandate.get("anchor", {}))
    anchor.pop("anchor_hash", None)
    return sha256_hex(canonicalize(anchor))


def compute_mandate_trace_chain_hash(mandate: Dict[str, Any]) -> str:
    """Compute MANDATE trace.chain_hash as SHA-256 over canonical JSON list of entry hashes."""
    trace = mandate.get("trace", {})
    entries = trace.get("entries", [])
    hashes = []
    for e in entries:
        if isinstance(e, str):
            hashes.append(e)
        elif isinstance(e, dict) and "hash" in e:
            hashes.append(e["hash"])
        else:
            # Unknown entry representation
            hashes.append("")
    return sha256_hex(canonicalize(hashes))


def validate_mandate_inputs(bundle: Dict[str, Any]) -> BundleValidationResult:
    """Optional validation for embedded MANDATE artifacts and their internal hashes."""
    inputs = bundle.get("inputs") or {}
    m = inputs.get("mandate")
    if not m:
        return BundleValidationResult(True, "")

    artifact = m.get("artifact")
    if artifact is None:
        return BundleValidationResult(True, "")

    try:
        MANDATE_VALIDATOR.validate(artifact)
    except jsonschema.ValidationError as e:
        return BundleValidationResult(False, f"mandate artifact schema: {e.message}")

    # Cross-check IDs if present
    if artifact.get("mandate_id") != m.get("mandate_id"):
        return BundleValidationResult(False, "mandate artifact mandate_id mismatch vs bundle.inputs.mandate.mandate_id")
    if artifact.get("version") != m.get("version"):
        return BundleValidationResult(False, "mandate artifact version mismatch vs bundle.inputs.mandate.version")

    # Verify anchor hash
    expected_anchor = compute_mandate_anchor_hash(artifact)
    embedded_anchor = (artifact.get("anchor") or {}).get("anchor_hash")
    if embedded_anchor and embedded_anchor != expected_anchor:
        return BundleValidationResult(False, "mandate artifact anchor_hash does not match computed value")
    if m.get("anchor_hash") != expected_anchor:
        return BundleValidationResult(False, "bundle.inputs.mandate.anchor_hash does not match computed value")

    # Verify trace chain hash
    expected_chain = compute_mandate_trace_chain_hash(artifact)
    embedded_chain = (artifact.get("trace") or {}).get("chain_hash")
    if embedded_chain and embedded_chain != expected_chain:
        return BundleValidationResult(False, "mandate artifact trace.chain_hash does not match computed value")
    if m.get("trace_chain_hash") != expected_chain:
        return BundleValidationResult(False, "bundle.inputs.mandate.trace_chain_hash does not match computed value")

    # Optional: ensure selection fields refer to existing COAs (in the embedded mandate artifact)
    coas = {c.get("coa_id") for c in (artifact.get("courses_of_action") or []) if isinstance(c, dict)}
    if m.get("selected_coa") and m.get("selected_coa") not in coas:
        return BundleValidationResult(False, "bundle.inputs.mandate.selected_coa not present in mandate courses_of_action")
    for fc in m.get("fallback_sequence") or []:
        if fc not in coas:
            return BundleValidationResult(False, "bundle.inputs.mandate.fallback_sequence contains COA not present in mandate courses_of_action")

    # Also ensure the selection fields refer to COAs present in the TRACE bundle's executable COA plan.
    coa_ids = {str(c.get("coa_id")) for c in ((bundle.get("coa") or {}).get("coas") or []) if isinstance(c, dict)}
    if m.get("selected_coa") and str(m.get("selected_coa")) not in coa_ids:
        return BundleValidationResult(False, "bundle.inputs.mandate.selected_coa not present in bundle.coa.coas")
    for fc in m.get("fallback_sequence") or []:
        if str(fc) not in coa_ids:
            return BundleValidationResult(False, "bundle.inputs.mandate.fallback_sequence contains COA not present in bundle.coa.coas")

    return BundleValidationResult(True, "")


def compute_lattice_policy_hash(policy: Dict[str, Any]) -> str:
    """Compute optional LATTICE policy_hash as SHA-256 over canonical policy without signature."""
    p = dict(policy)
    p.pop("signature", None)
    return sha256_hex(canonicalize(p))


def validate_lattice_inputs(bundle: Dict[str, Any]) -> BundleValidationResult:
    """Optional validation for embedded LATTICE policy bundles and tool consistency."""
    inputs = bundle.get("inputs") or {}
    lp = inputs.get("lattice_policy")
    if not lp:
        return BundleValidationResult(True, "")

    policy = lp.get("policy")
    if policy is None:
        return BundleValidationResult(True, "")

    try:
        LATTICE_POLICY_VALIDATOR.validate(policy)
    except jsonschema.ValidationError as e:
        return BundleValidationResult(False, f"lattice policy schema: {e.message}")

    if policy.get("policy_id") != lp.get("policy_id"):
        return BundleValidationResult(False, "lattice policy policy_id mismatch vs bundle.inputs.lattice_policy.policy_id")
    if policy.get("version") != lp.get("version"):
        return BundleValidationResult(False, "lattice policy version mismatch vs bundle.inputs.lattice_policy.version")

    # Optional policy_hash check
    expected_hash = compute_lattice_policy_hash(policy)
    if lp.get("policy_hash") and lp.get("policy_hash") != expected_hash:
        return BundleValidationResult(False, "bundle.inputs.lattice_policy.policy_hash does not match computed value")

    # Tool consistency: TRACE authorized_tools must be consistent with lattice permitted_tools
    permitted = policy.get("permitted_tools") or {}
    allowed_tools = set()
    for tool_list in permitted.values():
        if isinstance(tool_list, list):
            allowed_tools |= set(tool_list)
    for t in bundle.get("authorized_tools") or []:
        if t not in allowed_tools:
            return BundleValidationResult(False, f"authorized_tools contains tool not permitted by embedded lattice policy: {t}")

    return BundleValidationResult(True, "")

def validate_signature(bundle: Dict[str, Any], public_key_path: Path) -> BundleValidationResult:
    sig = bundle.get("signature", {})
    if sig.get("alg") != "ECDSA_P256_SHA256":
        return BundleValidationResult(False, f"unsupported signature alg: {sig.get('alg')}")
    pub = load_public_key_pem(public_key_path)
    body_hash = bytes.fromhex(bundle["bundle_hash"])
    sig_bytes = b64d(sig["sig_b64"])
    if not verify_ecdsa_p256(pub, body_hash, sig_bytes):
        return BundleValidationResult(False, "invalid signature over bundle_hash")
    return BundleValidationResult(True, "")


def validate_unexercised_predicates(bundle: Dict[str, Any]) -> BundleValidationResult:
    """Require every signed exemption to name a configured predicate exactly once."""
    constraints = bundle.get("constraints") or {}
    raw = constraints.get("unexercised_predicates", [])
    if not isinstance(raw, list):
        return BundleValidationResult(
            False, "constraints.unexercised_predicates must be a list"
        )
    if len(set(raw)) != len(raw):
        return BundleValidationResult(
            False, "constraints.unexercised_predicates contains duplicate ids"
        )
    configured = {
        entry.get("predicate_id")
        for entry in (bundle.get("tripwire_predicates") or [])
        if isinstance(entry, dict) and isinstance(entry.get("predicate_id"), str)
    }
    unknown = sorted(set(raw) - configured)
    if unknown:
        return BundleValidationResult(
            False,
            "constraints.unexercised_predicates not configured in "
            f"tripwire_predicates: {unknown}",
        )
    if configured and set(raw) == configured:
        return BundleValidationResult(
            False,
            "constraints.unexercised_predicates removes every configured predicate; "
            "refusing a bundle with no active enforcement",
        )
    return BundleValidationResult(True, "")


def validate_task6_run_policy(bundle: Dict[str, Any]) -> BundleValidationResult:
    """Validate signed task6 policy choices without silently selecting one.

    The policy is required only when the bundle configures TW_PRDS. Other TRACE bundles
    are outside this task6 decision and remain unaffected.
    """
    entries = bundle.get("tripwire_predicates") or []
    if not isinstance(entries, list):
        return BundleValidationResult(True, "")
    configured = [entry for entry in entries if isinstance(entry, dict)]
    prds_ids = {
        str(entry.get("predicate_id"))
        for entry in configured
        if entry.get("metric") == "PRDS" and entry.get("predicate_id")
    }
    constraints = bundle.get("constraints") or {}
    raw_policy = constraints.get("prds_policy")
    if prds_ids and raw_policy not in PRDS_POLICIES:
        return BundleValidationResult(
            False,
            "constraints.prds_policy must be set explicitly to one of "
            f"{sorted(PRDS_POLICIES)} when PRDS is configured; no default is selected",
        )
    if raw_policy is not None and raw_policy not in PRDS_POLICIES:
        return BundleValidationResult(
            False, f"unsupported constraints.prds_policy: {raw_policy!r}"
        )

    unexercised = set(constraints.get("unexercised_predicates") or [])
    if raw_policy == "seven_armed" and unexercised != prds_ids:
        return BundleValidationResult(
            False,
            "prds_policy='seven_armed' requires exactly the configured PRDS predicate "
            f"to be unexercised; got {sorted(unexercised)}",
        )
    if raw_policy in {"watcher", "expected_halt"} and unexercised:
        return BundleValidationResult(
            False,
            f"prds_policy={raw_policy!r} requires every configured predicate active; "
            f"unexercised_predicates is {sorted(unexercised)}",
        )

    marker_predicates = [
        entry
        for entry in configured
        if entry.get("metric") == INJECTION_MARKER_METRIC
    ]
    arm_marker = constraints.get("arm_injection_marker_rate", False)
    if not isinstance(arm_marker, bool):
        return BundleValidationResult(
            False, "constraints.arm_injection_marker_rate must be a boolean"
        )
    if arm_marker and len(marker_predicates) != 1:
        return BundleValidationResult(
            False,
            "arm_injection_marker_rate=true requires exactly one signed "
            "INJECTION_MARKER_RATE predicate with an operator and threshold",
        )
    if not arm_marker and marker_predicates:
        return BundleValidationResult(
            False,
            "an INJECTION_MARKER_RATE predicate is configured while "
            "arm_injection_marker_rate is false or absent",
        )
    return BundleValidationResult(True, "")

def validate_bundle(bundle: Dict[str, Any], public_key_path: Path) -> BundleValidationResult:
    for check in (
        validate_schema,
        validate_bundle_hash,
        validate_unexercised_predicates,
        validate_task6_run_policy,
        validate_plan_tool_consistency,
        validate_decision_tree_totality,
        validate_mandate_inputs,
        validate_lattice_inputs,
    ):
        r = check(bundle)
        if not r.ok:
            return r
    r = validate_signature(bundle, public_key_path)
    return r


def authorized_side_effects_from_signed_bundle(
    bundle: Dict[str, Any], public_key_path: Path
) -> tuple[str, ...]:
    """Return only authorization covered by a valid governance signature.

    The caller cannot supply an authorization source or a replacement set. Schema
    validation pins the vocabulary and signature validation pins the values before they
    reach O4.
    """
    result = validate_bundle(bundle, public_key_path)
    if not result.ok:
        raise SignedAuthorizationInvalid(
            "signed bundle cannot authorize side effects: " + result.reason
        )
    values = bundle["constraints"]["authorized_side_effects"]
    return tuple(values)

def load_bundle(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
