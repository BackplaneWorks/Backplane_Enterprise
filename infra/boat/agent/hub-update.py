#!/usr/bin/python3
"""Root timer. Only install bytes pinned by an operator via EC2 metadata."""
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import time

BIN = Path("/usr/local/bin/backplane-hub")
STATE = Path("/var/lib/bp-hub-update")
UNIT = "bp-boat-hub.service"
TAG = "/latest/meta-data/tags/instance/backplane:hub-update"
LIMIT = 192 * 1024 * 1024


def pin():
    c = http.client.HTTPConnection("169.254.169.254", timeout=2)
    try:
        c.request("PUT", "/latest/api/token", headers={"X-aws-ec2-metadata-token-ttl-seconds": "30"})
        r = c.getresponse()
        if r.status != 200:
            return None
        c.request("GET", TAG, headers={"X-aws-ec2-metadata-token": r.read().decode()})
        r = c.getresponse()
        if r.status != 200:
            return None
        value = r.read(257).decode()
        if re.fullmatch(r"[0-9a-f]{32}:[0-9]{10}:[0-9a-f]{40}:[0-9a-f]{64}:[0-9a-f]{64}", value):
            fields = value.split(":")
            if 0 < int(fields[1]) - time.time() <= 240:
                return fields
    finally:
        c.close()


def guest(*cmd, timeout=5):
    return subprocess.check_output(["/usr/sbin/runuser", "-u", "boat", "--", *cmd],
                                   stderr=subprocess.DEVNULL, timeout=timeout)


def relay(job, action):
    # Certificate files are guest-controlled. Never read them as root.
    base = guest("/usr/bin/grep", "-m1", "^RELAY_MTLS_API_URL=https://",
                 "/etc/backplane-boat/config.env").decode().strip().split("=", 1)[1]
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?/?", base):
        raise ValueError("invalid relay URL")
    d = "/etc/backplane-boat/certs/"
    return guest("/usr/bin/curl", "-qfsS", "--noproxy", "*", "--proto", "=https",
                 "--tlsv1.3", "--max-time", "25", "--max-filesize", "50331648",
                 "--cacert", d+"ca.pem", "--cert", d+"device.crt", "--key", d+"device.key",
                 "-X", "POST", "--url", f"{base.rstrip('/')}/v1/relay/vm/update/{job}/{action}",
                 timeout=28)


def hello():
    # Decode the untrusted CBOR in the same unprivileged account as the hub.
    return json.loads(guest("/usr/bin/python3", "-I", "-c", """
import cbor2, http.client, json
c = http.client.HTTPConnection('127.0.0.1', 3798, timeout=1)
c.request('GET','/hello')
r = c.getresponse()
if r.status != 200: raise ValueError()
h = cbor2.loads(r.read(4096))
print(json.dumps([h['busy'], h['commit'], 'migrating' in h]))
""", timeout=2))


def restart(commit):
    subprocess.run(["systemctl", "restart", UNIT], check=True, timeout=30)
    for _ in range(12):
        try:
            if hello()[1] == commit:
                time.sleep(1)
                if hello()[1] == commit:
                    return
        except (subprocess.SubprocessError, ValueError, OSError):
            pass
        time.sleep(0.5)
    raise RuntimeError("hub health check failed")


def apply(fields):
    job, _, commit, digest, packed = fields
    payload = relay(job, "fetch")
    if hashlib.sha256(payload).hexdigest() != packed:
        raise ValueError("archive pin mismatch")
    raw = gzip.decompress(payload)
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != digest or not raw.startswith(b"\x7fELF"):
        raise ValueError("binary pin mismatch")
    stage = BIN.with_suffix(".staged")
    previous = BIN.with_suffix(".previous")
    stage.unlink(missing_ok=True)
    try:
        with stage.open("xb") as f:
            f.write(raw)
            os.fchmod(f.fileno(), 0o755)
            os.fsync(f.fileno())
        if pin() != fields:
            raise ValueError("deployment withdrawn")
        busy, old_commit, migrating = hello()
        if type(busy) is not int or busy != 0 or migrating:
            return "busy"
        previous.unlink(missing_ok=True)
        os.link(BIN, previous)
        os.replace(stage, BIN)
        try:
            restart(commit)
            return "ok"
        except Exception:
            os.replace(previous, BIN)
            restart(old_commit)
            return "restored"
    finally:
        stage.unlink(missing_ok=True)


def main():
    fields = pin()
    if not fields:
        return
    job = fields[0]
    # A persistent receipt prevents retries/restarts if the acknowledgement is lost.
    record = STATE / "last"
    if not record.exists() or record.read_text().split()[0] != job:
        record.write_text(job + " failed")
        try:
            result = apply(fields)
        except Exception:
            result = "failed"
        record.write_text(job + " " + result)
    relay(job, record.read_text().split()[1])


if __name__ == "__main__":
    main()
