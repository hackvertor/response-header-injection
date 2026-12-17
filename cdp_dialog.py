#!/usr/bin/env python3
"""Load a URL in headless Chrome over --remote-debugging-pipe and report any JavaScript dialog (alert/confirm/prompt).
Usage: cdp_dialog.py <url> [timeout_seconds]
Chrome binary: $CHROME, else google-chrome / chromium / chrome on PATH.
Prints 'DIALOG <type> <message> url=...', 'LOAD FAILED <net error>' for the main document, or 'NO DIALOG'."""
import json, os, select, shutil, subprocess, sys, tempfile, time
CHROME = os.environ.get("CHROME") or next((p for p in (shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser", "chrome")) if p), None)
if not CHROME: sys.exit("set $CHROME to your Chrome/Chromium binary")

url = sys.argv[1]; timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 8
to_chrome_r, to_chrome_w = os.pipe(); from_chrome_r, from_chrome_w = os.pipe()
profile = tempfile.mkdtemp(prefix="cdp-")
def child_fds():  # Chrome reads commands on fd 3 and writes responses/events on fd 4
    os.dup2(to_chrome_r, 3); os.dup2(from_chrome_w, 4)
proc = subprocess.Popen([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", f"--user-data-dir={profile}",
                         "--remote-debugging-pipe", "about:blank"], pass_fds=(3, 4), preexec_fn=child_fds,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.close(to_chrome_r); os.close(from_chrome_w)
buf, msg_id = b"", 0
def send(method, params=None, session=None):
    global msg_id
    msg_id += 1
    m = {"id": msg_id, "method": method, "params": params or {}}
    if session: m["sessionId"] = session
    os.write(to_chrome_w, json.dumps(m).encode() + b"\0")
    return msg_id
def messages(deadline):
    global buf
    while time.time() < deadline:
        r, _, _ = select.select([from_chrome_r], [], [], 0.2)
        if not r: continue
        chunk = os.read(from_chrome_r, 65536)
        if not chunk: return
        buf += chunk
        while b"\0" in buf:
            raw, buf = buf.split(b"\0", 1)
            yield json.loads(raw)
def wait_result(i, deadline):
    for m in messages(deadline):
        if m.get("id") == i: return m.get("result", {})
    return {}
try:
    deadline = time.time() + timeout
    tid = wait_result(send("Target.createTarget", {"url": "about:blank"}), deadline).get("targetId")
    sid = wait_result(send("Target.attachToTarget", {"targetId": tid, "flatten": True}), deadline).get("sessionId")
    wait_result(send("Page.enable", session=sid), deadline)
    wait_result(send("Network.enable", session=sid), deadline)
    send("Page.navigate", {"url": url}, session=sid)
    for m in messages(deadline):
        if m.get("method") == "Page.javascriptDialogOpening":
            p = m["params"]
            print(f"DIALOG {p.get('type')} {p.get('message')!r} url={p.get('url', '')[:60]}")
            break
        if m.get("method") == "Network.loadingFailed" and m["params"].get("type") == "Document":
            print(f"LOAD FAILED {m['params'].get('errorText')}")
            break
    else:
        print("NO DIALOG")
finally:
    proc.kill(); proc.wait()
