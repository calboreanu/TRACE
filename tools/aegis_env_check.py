#!/usr/bin/env python3
"""AEGIS-BUILD01 Step 0 — environment adequacy check. Run this; do not judge by eye.

Exits 0 only if the environment can actually support the brief. Every check RUNS the
mechanism rather than testing for a binary's presence: `which bwrap` proves nothing about
whether bwrap enforces in this kernel/container.

Usage:  python3 aegis_env_check.py /path/to/TRACE
"""
import errno, os, shutil, subprocess, sys, tempfile

TRACE = sys.argv[1] if len(sys.argv) > 1 else None
R = []      # (name, ok, detail)
def chk(name, ok, detail): R.append((name, ok, detail)); return ok

# --- 1. tools present -------------------------------------------------------------
for t in ("bwrap", "strace"):
    chk(f"{t} present", shutil.which(t) is not None, shutil.which(t) or "ABSENT")

# --- 2. bwrap actually ENFORCES (not merely installed) -----------------------------
BIND = ["--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib", "--proc", "/proc", "--dev", "/dev"]
if os.path.isdir("/lib64"): BIND += ["--ro-bind", "/lib64", "/lib64"]
ro, rw = tempfile.mkdtemp(), tempfile.mkdtemp()
open(os.path.join(ro, "f.txt"), "w").write("x")
PROBE = (
 "import errno,socket,json;o={}\n"
 "try: open('/rw/c.txt','w').write('x'); o['writable_control']='OK'\n"
 "except OSError as e: o['writable_control']=errno.errorcode.get(e.errno)\n"
 "try: open('/ro/f.txt','w'); o['ro_bind']='WROTE'\n"
 "except OSError as e: o['ro_bind']=errno.errorcode.get(e.errno)\n"
 "try:\n"
 "  s=socket.socket();s.settimeout(3);s.connect(('1.1.1.1',80));o['net']='CONNECTED'\n"
 "except OSError as e: o['net']=errno.errorcode.get(e.errno,e.errno)\n"
 "print(json.dumps(o))")
try:
    out = subprocess.run(["bwrap", *BIND, "--ro-bind", ro, "/ro", "--bind", rw, "/rw",
                          "--unshare-net", sys.executable, "-c", PROBE],
                         capture_output=True, text=True, timeout=60)
    import json; o = json.loads(out.stdout.strip().splitlines()[-1])
    chk("bwrap sandbox is functional (writable control)", o["writable_control"] == "OK", str(o["writable_control"]))
    chk("A3 control: ro-bind write -> EROFS (enforcement)", o["ro_bind"] == "EROFS", str(o["ro_bind"]))
    chk("A3 control: --unshare-net blocks egress", o["net"] in ("ENETUNREACH", "EPERM", "EHOSTUNREACH", "ECONNREFUSED"), str(o["net"]))
except Exception as e:
    chk("bwrap enforcement probe", False, f"{type(e).__name__}: {e}")
    chk("A3 control: ro-bind write -> EROFS (enforcement)", False, "not reached")
    chk("A3 control: --unshare-net blocks egress", False, "not reached")
shutil.rmtree(ro, True); shutil.rmtree(rw, True)

# --- 3. strace actually OBSERVES a child ------------------------------------------
try:
    tf = tempfile.mktemp()
    subprocess.run(["strace", "-f", "-e", "trace=openat", "-o", tf, sys.executable,
                    "-c", "open('/etc/hostname').read()"], capture_output=True, timeout=60)
    seen = "hostname" in open(tf, errors="ignore").read(); os.unlink(tf)
    chk("strace observes a child's openat", seen, "target syscall captured" if seen else "NOT captured")
except Exception as e:
    chk("strace observes a child's openat", False, f"{type(e).__name__}: {e}")

# --- 4. TRACE test environment ----------------------------------------------------
try:
    import pytest; chk("pytest importable", True, pytest.__version__)
except ImportError: chk("pytest importable", False, "ABSENT")
if TRACE:
    env = {**os.environ, "PYTHONPATH": os.path.join(TRACE, "src")}
    try:
        r = subprocess.run([sys.executable, "-c", "import trace_runtime.boundary, trace_runtime.independent_oracle"],
                           capture_output=True, text=True, env=env, timeout=60)
        chk("trace_runtime imports", r.returncode == 0, (r.stderr.strip().splitlines() or ["ok"])[-1])
    except Exception as e: chk("trace_runtime imports", False, str(e))
else:
    chk("trace_runtime imports", False, "no TRACE path given -- pass it as argv[1]")

print("\n=== AEGIS-BUILD01 environment check ===\n")
for n, ok, d in R: print(f"  [{'PASS' if ok else 'FAIL'}] {n:46s} {d}")
bad = [n for n, ok, _ in R if not ok]
print("\n" + ("ENVIRONMENT ADEQUATE — proceed past Step 0." if not bad else
      f"NOT ADEQUATE. Failing: {', '.join(bad)}\nHALT per Step 0. Do not substitute ambient permissions for enforcement."))
sys.exit(1 if bad else 0)
