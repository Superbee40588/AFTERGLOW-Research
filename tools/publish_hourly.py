#!/usr/bin/env python3
"""AFTERGLOW hourly publisher.

Watches the approved public source set (docs/*.md and CHANGELOG.md) inside the
repository, rebuilds the site when something changed, validates it, and
commits + pushes only when there is a meaningful change.

Safety rules:
  * never reads the private research tree;
  * a lock file prevents overlapping runs;
  * at most 3 network retries, then stop and leave an AUTH-REQUIRED / FAILED
    marker instead of looping;
  * credentials are never written anywhere - Git Credential Manager holds them.
"""
import os, sys, json, time, datetime, hashlib, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, ".publish-state.json")
LOCK = os.path.join(ROOT, ".publish.lock")
LOGDIR = os.path.join(ROOT, "logs")
WATCH = [os.path.join(ROOT, "docs")] + [os.path.join(ROOT, "CHANGELOG.md")]
GIT = os.environ.get("AFTERGLOW_GIT") or "git"
REMOTE = "origin"
BRANCH = "main"
PAGES = "https://superbee40588.github.io/AFTERGLOW-Research/"

os.makedirs(LOGDIR, exist_ok=True)
STAMP = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
LOGFILE = os.path.join(LOGDIR, "publish-%s.log" % datetime.datetime.now().strftime("%Y%m"))

def log(msg):
    line = "[%s] %s" % (STAMP, msg)
    print(line)
    with open(LOGFILE, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")

def run(args, timeout=180):
    p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")

def watched_files():
    out = []
    for w in WATCH:
        if os.path.isdir(w):
            for n in sorted(os.listdir(w)):
                if n.endswith(".md"):
                    out.append(os.path.join(w, n))
        elif os.path.isfile(w):
            out.append(w)
    return out

def hashes():
    h = {}
    for f in watched_files():
        rel = os.path.relpath(f, ROOT).replace("\\", "/")
        h[rel] = hashlib.sha256(open(f, "rb").read()).hexdigest()
    return h

def acquire_lock():
    if os.path.exists(LOCK):
        age = time.time() - os.path.getmtime(LOCK)
        if age < 7200:
            return False
        log("stale lock (%.0fs) - taking over" % age)
    open(LOCK, "w").write(str(os.getpid()))
    return True

def release_lock():
    try:
        os.remove(LOCK)
    except OSError:
        pass

def marker(name, text):
    with open(os.path.join(LOGDIR, name), "w", encoding="utf-8") as fh:
        fh.write("[%s] %s\n" % (STAMP, text))

def main():
    if not acquire_lock():
        log("another publish run holds the lock - exiting")
        return 0
    try:
        old = {}
        if os.path.exists(STATE):
            try:
                old = json.load(open(STATE, encoding="utf-8")).get("hashes", {})
            except Exception:
                old = {}
        cur = hashes()
        changed = sorted(k for k in cur if old.get(k) != cur[k])
        removed = sorted(k for k in old if k not in cur)
        if not changed and not removed:
            log("no meaningful changes - nothing to publish")
            return 0
        log("changes: " + ", ".join(changed + ["-" + r for r in removed]))

        rc, out = run([sys.executable, os.path.join(ROOT, "tools", "build_site.py")])
        if rc != 0:
            log("build/validation FAILED - not publishing")
            log(out.strip()[-1500:])
            marker("BUILD-FAILED", "site build failed; see " + os.path.basename(LOGFILE))
            return 1
        log("build OK")

        # pull first so a stale clone cannot push a non-fast-forward
        rc, out = run([GIT, "pull", "--rebase", "--autostash", REMOTE, BRANCH])
        if rc != 0:
            log("git pull failed (continuing - may be offline): " + out.strip()[-300:])

        rc, out = run([GIT, "add", "-A"])
        rc, out = run([GIT, "status", "--porcelain"])
        if not out.strip():
            log("nothing staged after build - no commit")
            json.dump({"hashes": cur, "published": STAMP}, open(STATE, "w"))
            return 0

        msg = "Auto-publish research update %s" % STAMP
        rc, out = run([GIT, "commit", "-m", msg])
        if rc != 0:
            log("commit failed: " + out.strip()[-400:])
            return 1
        log("committed")

        for attempt in range(1, 4):
            rc, out = run([GIT, "push", REMOTE, BRANCH], timeout=240)
            if rc == 0:
                log("pushed (attempt %d)" % attempt)
                json.dump({"hashes": cur, "published": STAMP}, open(STATE, "w"))
                # Pages check: best effort, never fatal
                time.sleep(20)
                for t in range(3):
                    rc2, out2 = run([sys.executable, "-c",
                        "import urllib.request as u;print(u.urlopen('%s',timeout=20).status)" % PAGES])
                    if rc2 == 0:
                        log("pages check: HTTP " + out2.strip())
                        break
                    time.sleep(20)
                try:
                    if os.path.exists(os.path.join(LOGDIR, "AUTH-REQUIRED")):
                        os.remove(os.path.join(LOGDIR, "AUTH-REQUIRED"))
                except OSError:
                    pass
                return 0
            log("push attempt %d failed: %s" % (attempt, out.strip()[-300:]))
            if "Authentication failed" in out or "could not read Username" in out or "terminal prompts disabled" in out:
                marker("AUTH-REQUIRED", "GitHub authentication needed; run a manual push once.")
                log("authentication required - stopping, no retry loop")
                return 1
            time.sleep(20)
        marker("PUSH-FAILED", "push failed three times; see " + os.path.basename(LOGFILE))
        log("push failed three times - stopping")
        return 1
    finally:
        release_lock()

if __name__ == "__main__":
    sys.exit(main())
