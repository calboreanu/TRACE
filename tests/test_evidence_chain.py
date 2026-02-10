from pathlib import Path
import json
import tempfile

from trace_runtime.crypto import generate_ecdsa_p256_keypair, save_private_key_pem, save_public_key_pem, sign_ecdsa_p256, b64e
from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.evidence import EvidenceChain, EvidenceSigner, load_chain, verify_chain

def test_evidence_chain_detects_tampering():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # Keys
        priv, pub = generate_ecdsa_p256_keypair()
        priv_path = td/"evidence_private.pem"
        pub_path = td/"evidence_public.pem"
        save_private_key_pem(priv, priv_path)
        save_public_key_pem(pub, pub_path)

        signer = EvidenceSigner(key_id="k1", private_key_path=priv_path)

        bundle_hash = "11"*32  # demo placeholder
        out = td/"evidence.jsonl"
        chain = EvidenceChain(operation_id="op", bundle_hash=bundle_hash, signer=signer, out_path=out)
        chain.append_event("OP_START", {"x": 1}, 0)
        chain.append_event("TOOL_INVOCATION", {"tool_id": "echo"}, 0)
        chain.seal(0)

        records = load_chain(out)
        ok, warnings = verify_chain(records, bundle_hash, pub_path)
        assert ok

        # Tamper with a record
        records[1]["body"]["tool_id"] = "evil"
        tampered_path = td/"tampered.jsonl"
        tampered_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

        ok2, warnings2 = verify_chain(load_chain(tampered_path), bundle_hash, pub_path)
        assert not ok2
