#!/usr/bin/env python3
# Run a command in its own session and kill that session after N seconds, so a
# child waiting on a macOS authorization prompt cannot hold the CI step until
# the job timeout.
import os
import signal
import subprocess
import sys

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
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    rc = 124
sys.exit(rc)
