#!/usr/bin/env python3
# Run a command in its own session and kill the whole session after N seconds,
# so a child waiting on a macOS authorization prompt cannot hold the CI step.
import os, signal, subprocess, sys

limit = int(sys.argv[1])
cmd = sys.argv[2:]
p = subprocess.Popen(cmd, start_new_session=True)
try:
    rc = p.wait(timeout=limit)
except subprocess.TimeoutExpired:
    print("bounded.py: %s exceeded %ss; killing" % (" ".join(cmd), limit), flush=True)
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    subprocess.run(["sudo", "-n", "pkill", "-9", "-f", "SecurityAgent"])
    subprocess.run(["sudo", "-n", "pkill", "-9", "-x", "security"])
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    rc = 124
sys.exit(rc)
