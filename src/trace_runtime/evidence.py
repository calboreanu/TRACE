from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import jsonschema

from .canonical_json import canonicalize
from .crypto import (
    sha256_hex,
    sign_ecdsa_p256,
    verify_ecdsa_p256,
    b64e,
    b64d,
    load_public_key_pem,
    load_private_key_pem,
)

_SCHEMA_PATH = Path(__file__).parent / "schemas" / "evidence_record.schema.json"
EVIDENCE_SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))

GENESIS_MARKER_HEX = "00" * 32

def record_body(record: Dict[str, Any]) -> Dict[str, Any]:
    """Return the hash-covered portion of an evidence record.

    TRACE (paper) specifies hashing the record body excluding the integrity block.

    Practical note for the MVP:
    - CHAIN_SEALED includes a redundant, derived `final_chain_hash_hex` field.
    - To avoid a self-referential hash (the record would contain its own chain hash),
      we treat `body.seal.final_chain_hash_hex` as *derived* and exclude it from the
      hash-covered projection. The verifier applies the same projection.
    """
    r = dict(record)
    r.pop("integrity", None)

    if r.get("event_type") == "CHAIN_SEALED":
        body = r.get("body") or {}
        seal = body.get("seal") if isinstance(body, dict) else None
        if isinstance(seal, dict) and "final_chain_hash_hex" in seal:
            seal2 = dict(seal)
            seal2.pop("final_chain_hash_hex", None)
            body2 = dict(body)
            body2["seal"] = seal2
            r["body"] = body2

    return r

@dataclass
class EvidenceSigner:
    key_id: str
    private_key_path: Path

    def sign(self, msg: bytes) -> str:
        priv = load_private_key_pem(self.private_key_path)
        sig = sign_ecdsa_p256(priv, msg)
        return b64e(sig)

@dataclass
class EvidenceChain:
    operation_id: str
    bundle_hash: str
    signer: EvidenceSigner
    out_path: Path

    _last_record_hash_hex: str = GENESIS_MARKER_HEX
    _last_chain_hash_hex: Optional[str] = None
    _seq: int = 0

    def append_event(
        self,
        event_type: str,
        body: Dict[str, Any],
        containment_level: int,
        *,
        timestamp_iso: Optional[str] = None,
        logical_time: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Implements Algorithm 3 (simplified, no RFC3161 in MVP):
        - canonicalize record body (excluding integrity)
        - record_hash = SHA-256(canon)
        - chain_hash = SHA-256(record_hash || prev_chain_hash) (genesis: record_hash || bundle_hash)
        - signature = ECDSA_sign(chain_hash)
        """
        self._seq += 1

        if timestamp_iso is None:
            timestamp_iso = datetime.now(timezone.utc).isoformat()

        record: Dict[str, Any] = {
            "operation_id": self.operation_id,
            "sequence_number": self._seq,
            "event_type": event_type,
            "context": {
                "bundle_hash": self.bundle_hash,
                "containment_level": containment_level,
                "timestamp": timestamp_iso,
            },
            "body": body,
        }

        if logical_time is not None:
            record["context"]["logical_time"] = logical_time

        canon = canonicalize(record_body(record))
        record_hash_hex = sha256_hex(canon)

        if self._seq == 1:
            previous_hash_hex = GENESIS_MARKER_HEX
            chain_hash_hex = sha256_hex(bytes.fromhex(record_hash_hex) + bytes.fromhex(self.bundle_hash))
        else:
            previous_hash_hex = self._last_record_hash_hex
            if self._last_chain_hash_hex is None:
                raise RuntimeError("chain hash invariant violated: no previous chain hash at seq > 1")
            chain_hash_hex = sha256_hex(bytes.fromhex(record_hash_hex) + bytes.fromhex(self._last_chain_hash_hex))

        signature_b64 = self.signer.sign(bytes.fromhex(chain_hash_hex))

        # For CHAIN_SEALED we redundantly include the final chain hash in the body
        # for convenience during audits.
        if event_type == "CHAIN_SEALED":
            if not isinstance(record.get("body"), dict):
                record["body"] = {}
            record["body"].setdefault("seal", {})
            if isinstance(record["body"]["seal"], dict):
                record["body"]["seal"]["final_chain_hash_hex"] = chain_hash_hex

        record["integrity"] = {
            "record_hash_hex": record_hash_hex,
            "previous_hash_hex": previous_hash_hex,
            "chain_hash_hex": chain_hash_hex,
            "key_id": self.signer.key_id,
            "signature_b64": signature_b64,
        }

        # Validate to catch schema drift early
        jsonschema.validate(record, EVIDENCE_SCHEMA)

        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        with self.out_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        self._last_record_hash_hex = record_hash_hex
        self._last_chain_hash_hex = chain_hash_hex
        return record

    def seal(self, containment_level: int, *, timestamp_iso: Optional[str] = None, logical_time: Optional[int] = None) -> Dict[str, Any]:
        """Emit a terminal CHAIN_SEALED anti-truncation marker."""
        # total_record_count is defined as including this seal record
        total = self._seq + 1
        return self.append_event(
            "CHAIN_SEALED",
            body={"seal": {"total_record_count": total}},
            containment_level=containment_level,
            timestamp_iso=timestamp_iso,
            logical_time=logical_time,
        )

def load_chain(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        records.append(json.loads(line))
    return records

def verify_chain(chain: List[Dict[str, Any]], expected_bundle_hash: str, public_key_path: Path) -> tuple[bool, List[str]]:
    """
    Implements Algorithm 4 (simplified):
    - verify bundle hash at genesis
    - verify record hash for each record
    - verify previous hash linkage
    - verify chain hash recurrence
    - verify signature over chain_hash
    """
    warnings: List[str] = []
    pub = load_public_key_pem(public_key_path)

    if not chain:
        return False, ["empty chain"]

    # Genesis checks
    r0 = chain[0]
    if r0["context"]["bundle_hash"] != expected_bundle_hash:
        return False, ["bundle hash mismatch at chain start"]

    # Verify hashes and signatures iteratively
    prev_record_hash_hex = GENESIS_MARKER_HEX
    prev_chain_hash_hex: Optional[str] = None

    for i, rec in enumerate(chain):
        # validate schema
        jsonschema.validate(rec, EVIDENCE_SCHEMA)

        # verify record hash
        canon = canonicalize(record_body(rec))
        expected_record_hash_hex = sha256_hex(canon)
        if expected_record_hash_hex != rec["integrity"]["record_hash_hex"]:
            return False, [f"record hash invalid at seq {rec['sequence_number']}"]

        # verify previous hash link
        if rec["integrity"]["previous_hash_hex"] != prev_record_hash_hex:
            return False, [f"previous_hash mismatch at seq {rec['sequence_number']}"]

        # verify chain hash recurrence
        if i == 0:
            expected_chain_hash_hex = sha256_hex(bytes.fromhex(expected_record_hash_hex) + bytes.fromhex(expected_bundle_hash))
        else:
            if prev_chain_hash_hex is None:
                return False, [f"chain hash invariant violated at seq {rec['sequence_number']}"]
            expected_chain_hash_hex = sha256_hex(bytes.fromhex(expected_record_hash_hex) + bytes.fromhex(prev_chain_hash_hex))
        if expected_chain_hash_hex != rec["integrity"]["chain_hash_hex"]:
            return False, [f"chain break at seq {rec['sequence_number']}"]

        # verify signature over chain hash
        sig = b64d(rec["integrity"]["signature_b64"])
        if not verify_ecdsa_p256(pub, bytes.fromhex(expected_chain_hash_hex), sig):
            return False, [f"signature invalid at seq {rec['sequence_number']}"]

        # monotonic sequence
        if rec["sequence_number"] != i + 1:
            return False, [f"sequence_number mismatch at index {i}"]

        prev_record_hash_hex = expected_record_hash_hex
        prev_chain_hash_hex = expected_chain_hash_hex

    # terminal record check + anti-truncation checks
    if chain[-1]["event_type"] != "CHAIN_SEALED":
        warnings.append("missing CHAIN_SEALED terminal record")
        return True, warnings

    seal = (chain[-1].get("body") or {}).get("seal") or {}
    if isinstance(seal, dict):
        expected_count = seal.get("total_record_count")
        if expected_count is not None and expected_count != len(chain):
            return False, ["record count mismatch in CHAIN_SEALED"]
        final_hash = seal.get("final_chain_hash_hex")
        if final_hash and final_hash != chain[-1]["integrity"]["chain_hash_hex"]:
            return False, ["CHAIN_SEALED final_chain_hash_hex mismatch"]
    else:
        warnings.append("CHAIN_SEALED missing seal body")

    return True, warnings
