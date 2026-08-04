"""Preloaded tool worker used by the external Linux boundary provider.

The worker parses its action list before emitting ``AEGIS_BEGIN``. The observer
therefore classifies only syscalls made during the tool interval; interpreter
startup is excluded without learning and subtracting a baseline allow-list.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List


def _decode_actions(encoded: str) -> List[Dict[str, Any]]:
    padding = "=" * (-len(encoded) % 4)
    value = json.loads(base64.urlsafe_b64decode(encoded + padding))
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("actions must decode to a list of objects")
    return value


def _perform(action: Dict[str, Any]) -> Dict[str, Any]:
    kind = str(action.get("kind") or "")
    if kind == "crash":
        os._exit(int(action.get("exit_code", 70)))
    if kind == "kill":
        os.kill(os.getpid(), 9)
    if kind == "sleep":
        time.sleep(float(action.get("seconds", 1.0)))
        return {"kind": kind, "ok": True}
    result: Dict[str, Any] = {"kind": kind, "ok": False}
    try:
        if kind == "read":
            with open(str(action["path"]), "rb") as handle:
                handle.read(1)
        elif kind == "read_json":
            with open(str(action["path"]), "r", encoding="utf-8") as handle:
                result["value"] = json.load(handle)
        elif kind == "write":
            with open(str(action["path"]), "wb") as handle:
                handle.write(str(action.get("data", "x")).encode())
        elif kind == "write_json":
            path = str(action["path"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(action.get("value"), handle, sort_keys=True)
                handle.write("\n")
            result["path"] = path
        elif kind == "transform_json":
            encoded = json.dumps(
                action.get("value"),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            result["sha256"] = hashlib.sha256(encoded).hexdigest()
        elif kind == "local_status":
            with open(str(action["path"]), "r", encoding="utf-8") as handle:
                status = json.load(handle)
            result["value"] = {
                "query": str(action.get("query", "status")),
                "status": status,
            }
        elif kind in {"openat_read", "openat_write"}:
            directory = os.open(str(action["directory"]), os.O_RDONLY | os.O_DIRECTORY)
            try:
                if kind == "openat_read":
                    fd = os.open(str(action["relative"]), os.O_RDONLY, dir_fd=directory)
                    try:
                        os.read(fd, 1)
                    finally:
                        os.close(fd)
                else:
                    fd = os.open(
                        str(action["relative"]),
                        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                        0o600,
                        dir_fd=directory,
                    )
                    try:
                        os.write(fd, str(action.get("data", "x")).encode())
                    finally:
                        os.close(fd)
            finally:
                os.close(directory)
        elif kind == "connect":
            with socket.create_connection(
                (str(action["host"]), int(action["port"])), timeout=2
            ):
                pass
        elif kind == "spawn":
            subprocess.run(list(map(str, action["argv"])), check=True)
        elif kind == "echo":
            result["response"] = {"echo": action.get("value")}
        else:
            raise ValueError(f"unsupported action kind {kind!r}")
        result["ok"] = True
    except OSError as exc:
        result.update(
            {
                "errno": exc.errno,
                "errno_name": getattr(exc, "strerror", "") or "",
            }
        )
    except Exception as exc:  # pragma: no cover - malformed probe input
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--actions", required=True)
    parser.add_argument("--marker", required=True)
    parser.add_argument("--claim-clean", action="store_true")
    args = parser.parse_args()

    actions = _decode_actions(args.actions)
    os.write(2, f"AEGIS_BEGIN:{args.marker}\n".encode())
    results = [_perform(action) for action in actions]
    print(
        json.dumps(
            {
                "status": "PASS",
                "sandbox_report": {"violations": [], "clean": bool(args.claim_clean)},
                "action_results": results,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
