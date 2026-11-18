#!/bin/bash
# Build P1 on the MacBook under the shared verification lock. Log ends with exit=<rc>.
cd ~/castellan-p1 && exec python3 - <<'EOF'
import fcntl, subprocess, os
env = dict(os.environ, PATH=os.path.expanduser("~/.cargo/bin") + ":" + os.environ["PATH"])
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as l:
    fcntl.flock(l, fcntl.LOCK_EX)
    with open("build.log", "w") as out:
        rc = 0
        for cmd in (["cargo", "fmt"], ["cargo", "build", "--release"], ["cargo", "clippy", "--release", "--", "-D", "warnings"]):
            out.write("+ " + " ".join(cmd) + "\n"); out.flush()
            rc = subprocess.call(cmd, stdout=out, stderr=subprocess.STDOUT, env=env)
            out.write(f"rc={rc}\n"); out.flush()
            if rc: break
        out.write(f"exit={rc}\n")
    raise SystemExit(rc)
EOF
