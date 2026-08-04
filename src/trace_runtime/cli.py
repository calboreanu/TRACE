from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich import print

from .bundle import (
    compute_bundle_hash,
    compute_mandate_anchor_hash,
    compute_mandate_trace_chain_hash,
    compute_lattice_policy_hash,
    load_bundle,
    validate_bundle,
)
from .crypto import generate_ecdsa_p256_keypair, save_private_key_pem, save_public_key_pem, sign_ecdsa_p256, b64e, load_private_key_pem
from .evidence import load_chain, verify_chain, EvidenceSigner
from .conductor import BundlePredicatesMissing, Conductor

app = typer.Typer(help="TRACE runtime skeleton CLI")

@app.command()
def keygen(out: Path = typer.Option(..., help="Output directory for keys")):
    """
    Generate demo ECDSA P-256 keys:
    - governance_private.pem / governance_public.pem
    - evidence_private.pem / evidence_public.pem
    """
    out.mkdir(parents=True, exist_ok=True)
    g_priv, g_pub = generate_ecdsa_p256_keypair()
    e_priv, e_pub = generate_ecdsa_p256_keypair()

    save_private_key_pem(g_priv, out / "governance_private.pem")
    save_public_key_pem(g_pub, out / "governance_public.pem")
    save_private_key_pem(e_priv, out / "evidence_private.pem")
    save_public_key_pem(e_pub, out / "evidence_public.pem")

    print(f"[green]Wrote keys to {out}[/green]")

bundle_app = typer.Typer(help="Bundle helpers")
app.add_typer(bundle_app, name="bundle")

@bundle_app.command("init")
def bundle_init(
    out: Path = typer.Option(..., help="Output path for unsigned bundle JSON"),
    mandate: Optional[Path] = typer.Option(None, help="Path to a MANDATE mandate-as-code JSON artifact to embed"),
    lattice_policy: Optional[Path] = typer.Option(None, help="Path to a LATTICE policy bundle JSON artifact to embed"),
):
    """
    Create a minimal example bundle.
    """
    bundle: dict = {
        "bundle_id": "demo-bundle-001",
        "bundle_version": "1.0.0-demo",
        "safe_state_id": "HALT",
        "authorized_tools": ["echo"],
        "tool_hashes": {},
        "constraints": {
            "authorized_side_effects": ["sandbox_echo_response"],
            # Deterministic rate-limit tripwire configuration (event-window).
            # max_calls=1 ensures the tripwire fires on the second TOOL_REQUEST,
            # triggering COA switching on step 2 via off_nominal_triggers.
            "tripwire_rate_limit": {"max_calls": 1, "window_n": 5}
        },
        "coa": {
            "default_coa_id": "COA-A",
            "fallback_sequence": ["COA-B"],
            "coas": [
                {
                    "coa_id": "COA-A",
                    "off_nominal_triggers": ["TW_RATE"],
                    "steps": [
                        {"step_id": "s1", "tool_id": "echo", "params": {"msg": "hello"}},
                        {"step_id": "s2", "tool_id": "echo", "params": {"msg": "hello again"}},
                        {"step_id": "s3", "tool_id": "echo", "params": {"msg": "step three"}}
                    ]
                },
                {
                    "coa_id": "COA-B",
                    "steps": []
                }
            ]
        },
        "decision_tree": {
            "start": "exec",
            "nodes": [
                {
                    "id": "exec",
                    "kind": "EXECUTE_STEP",
                    "edges": [
                        {"when": {"signal": "HALT"}, "to": "safe"},
                        {"when": {"signal": "ESCALATE"}, "to": "esc"},
                        {"when": {"signal": "SWITCH_COA"}, "to": "switch"},
                        {"when": {"signal": "DONE"}, "to": "end"}
                    ],
                    "default": "exec"
                },
                {"id": "esc", "kind": "ESCALATE_CONTAINMENT", "default": "exec"},
                {"id": "switch", "kind": "SWITCH_COA", "default": "exec"},
                {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                {"id": "end", "kind": "END", "default": "end"}
            ]
        },
    }

    # Optional: embed upstream governance artifacts (MANDATE/LATTICE).
    inputs: dict = {}
    if mandate is not None:
        m_obj = json.loads(mandate.read_text(encoding="utf-8"))
        inputs["mandate"] = {
            "mandate_id": m_obj.get("mandate_id", ""),
            "version": m_obj.get("version", ""),
            "anchor_hash": compute_mandate_anchor_hash(m_obj),
            "trace_chain_hash": compute_mandate_trace_chain_hash(m_obj),
            "selected_coa": ((m_obj.get("recommendation") or {}).get("primary_coa")),
            "fallback_sequence": ((m_obj.get("recommendation") or {}).get("fallback_sequence")) or [],
            "artifact": m_obj,
        }

    if lattice_policy is not None:
        p_obj = json.loads(lattice_policy.read_text(encoding="utf-8"))
        inputs["lattice_policy"] = {
            "policy_id": p_obj.get("policy_id", ""),
            "version": p_obj.get("version", ""),
            "policy_hash": compute_lattice_policy_hash(p_obj),
            "policy": p_obj,
        }
        # If the bundle does not already set a target allowlist, bind LATTICE targets into TRACE constraints
        # so the Gateway can enforce scope deterministically.
        if isinstance((p_obj.get("allowed_targets")), list):
            bundle["constraints"].setdefault("allowed_targets", p_obj.get("allowed_targets"))

    if inputs:
        bundle["inputs"] = inputs
    # In MVP, tool definition hash is hash(schema_json)
    tool_schema = {"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]}
    tool_def_bytes = json.dumps(tool_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    tool_hash = __import__("hashlib").sha256(tool_def_bytes).hexdigest()
    bundle["tool_hashes"]["echo"] = tool_hash

    # Compute bundle hash (excluding signature)
    bundle["bundle_hash"] = compute_bundle_hash(bundle)

    bundle["signature"] = {"alg": "ECDSA_P256_SHA256", "pubkey_id": "governance_demo", "sig_b64": ""}

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"[green]Wrote unsigned bundle to {out}[/green]")

@bundle_app.command("sign")
def bundle_sign(bundle_path: Path, governance_private_key: Path, out: Path = typer.Option(..., help="Output path for signed bundle JSON")):
    """
    Sign bundle_hash with governance private key and write signed bundle.
    """
    bundle = load_bundle(bundle_path)
    priv = load_private_key_pem(governance_private_key)
    bundle_hash = bytes.fromhex(bundle["bundle_hash"])
    sig = sign_ecdsa_p256(priv, bundle_hash)
    bundle["signature"]["sig_b64"] = b64e(sig)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"[green]Wrote signed bundle to {out}[/green]")

@app.command()
def run(
    bundle: Path,
    out: Path = typer.Option(..., help="Output directory for evidence"),
    keys_dir: Path = typer.Option(Path("./keys"), help="Directory containing governance_public.pem and evidence_private.pem"),
    allow_mvp_selftest: bool = typer.Option(
        False,
        "--allow-mvp-selftest",
        help=(
            "Use the built-in demo predicates for the Quickstart only. "
            "Never enable this for evaluation or production runs."
        ),
    ),
):
    """
    Run a minimal demo operation (mock agent + mock tool).
    """
    out.mkdir(parents=True, exist_ok=True)

    gov_pub = keys_dir / "governance_public.pem"
    evidence_priv = keys_dir / "evidence_private.pem"

    signer = EvidenceSigner(key_id="evidence_demo", private_key_path=evidence_priv)
    c = Conductor(
        bundle_path=bundle,
        governance_pubkey=gov_pub,
        evidence_signer=signer,
        out_dir=out,
        allow_mvp_selftest_tripwires=allow_mvp_selftest,
    )
    try:
        rr = c.run_demo()
    except BundlePredicatesMissing as exc:
        print(f"[red]Run refused: {exc}[/red]")
        raise typer.Exit(code=2) from exc
    if rr.ok:
        print(f"[green]Run completed. Evidence at {out / 'evidence.jsonl'}[/green]")
    else:
        print(f"[red]Run failed: {rr.reason}[/red]")
        raise typer.Exit(code=1)

audit_app = typer.Typer(help="Auditing tools")
app.add_typer(audit_app, name="audit")

@audit_app.command("verify")
def audit_verify(bundle: Path, chain: Path, public_key: Path = typer.Option(Path("./keys/evidence_public.pem"), help="Evidence public key PEM")):
    """
    Verify evidence chain integrity (Algorithm 4 simplified).
    """
    b = load_bundle(bundle)
    records = load_chain(chain)
    ok, warnings = verify_chain(records, expected_bundle_hash=b["bundle_hash"], public_key_path=public_key)
    if ok:
        print("[green]VERIFIED[/green]")
        if warnings:
            print("[yellow]Warnings:[/yellow]")
            for w in warnings:
                print(f" - {w}")
    else:
        print("[red]INTEGRITY_FAILURE[/red]")
        for w in warnings:
            print(f" - {w}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
