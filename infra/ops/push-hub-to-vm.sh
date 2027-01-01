#!/usr/bin/env bash
# Production only. Call from a trusted operator shell with a verified build.
set -euo pipefail
# shellcheck source=infra/ops/operator-env.sh
source "$(dirname "${BASH_SOURCE[0]}")/operator-env.sh"
exec python3 -I - "$@" <<'PY'
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
from uuid import UUID

p = argparse.ArgumentParser(description="Push a pinned Linux x86_64 hub to an idle production VM")
p.add_argument("instance")
p.add_argument("tenant", type=UUID)
p.add_argument("vm", type=UUID)
p.add_argument("commit")
p.add_argument("sha256")
p.add_argument("binary", type=Path)
p.add_argument("--apply", action="store_true", help="stage, activate and wait for a VM receipt")
a = p.parse_args()
start = time.monotonic()
account = os.environ["BPE_AWS_ACCOUNT"]
prod = os.environ["BPE_PROD_INSTANCE"]
ip = os.environ["BPE_PROD_IP"]
container = "backplane-enterprise-app-1"
tag = "backplane:hub-update"


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def aws(*args):
    data = subprocess.check_output(["aws", "--region", os.environ["BPE_AWS_REGION"], "--output", "json", *args], timeout=30)
    return json.loads(data or b"null")


def ssh(command, data=b""):
    return subprocess.check_output(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                                    "-o", "IdentitiesOnly=yes", "-i", os.environ["BPE_PROD_SSH_KEY"],
                                    "ubuntu@"+ip, command], input=data, timeout=100)


def describe(i):
    res, = aws("ec2", "describe-instances", "--instance-ids", i)["Reservations"]
    item, = res["Instances"]
    check(res["OwnerId"] == account and item["InstanceId"] == i and item["State"]["Name"] == "running",
          "wrong account or stopped instance")
    return item, {t["Key"]: t["Value"] for t in item["Tags"]}


check(re.fullmatch("i-[0-9a-f]{17}", a.instance) and re.fullmatch("[0-9a-f]{40}", a.commit), "invalid instance/commit")
check(0 < a.binary.stat().st_size <= 192*1024*1024, "unexpected binary size")
raw = a.binary.read_bytes()
check(raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\x3e\x00", "expected x86_64 ELF")
check(hashlib.sha256(raw).hexdigest() == a.sha256, "SHA-256 mismatch")
blob = gzip.compress(raw, compresslevel=3, mtime=0)
check(len(blob) <= 48*1024*1024, "compressed artifact exceeds 48 MiB")
check(aws("sts", "get-caller-identity")["Account"] == account, "wrong AWS account")
server, names = describe(prod)
check(server["PublicIpAddress"] == ip and names["Name"] == os.environ["BPE_PROD_NAME"], "wrong control plane")
vm, tags = describe(a.instance)
check(tags == {"Name": "backplane-vm-"+str(a.vm), "backplane:managed": "true",
               "backplane:vm_id": str(a.vm), "backplane:tenant_id": str(a.tenant)}, "unexpected VM tags")
md = vm["MetadataOptions"]
check(md["HttpTokens"] == "required" and md["State"] == "applied" and md["InstanceMetadataTags"] == "disabled"
      and vm["Architecture"] == "x86_64" and not vm.get("IamInstanceProfile"), "unexpected VM configuration")
groups = aws("ec2", "describe-security-groups", "--group-ids", *(g["GroupId"] for g in vm["SecurityGroups"]))
check(not any(g["IpPermissions"] for g in groups["SecurityGroups"]), "VM has inbound rules")
print(f"verified {a.instance} {a.vm} {a.commit} {a.sha256} bytes={len(blob)}", flush=True)
if not a.apply:
    print("preflight only, no changes")
    raise SystemExit(0)

# Do not accidentally enable metadata tags on an image without the updater
# (BPE_LEGACY_AMIS: their IDs, separated by spaces).
check(vm["ImageId"] not in os.environ.get("BPE_LEGACY_AMIS", "").split(), "legacy AMI lacks updater")
job = secrets.token_hex(16)
file = f"/tmp/bp-update-{a.tenant}-{a.vm}-{job}"
docker = f"sudo -n docker exec -i {container}"
packed = hashlib.sha256(blob).hexdigest()
changed = tagged = False
status = None


def metadata(mode):
    aws("ec2", "modify-instance-metadata-options", "--instance-id", a.instance,
        "--instance-metadata-tags", mode, "--http-tokens", "required")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        options = describe(a.instance)[0]["MetadataOptions"]
        if options["State"] == "applied" and options["InstanceMetadataTags"] == mode:
            return
        time.sleep(1)
    raise SystemExit(f"job={job} metadata tags {mode} not confirmed after 120s; check EC2 before retrying")


def interrupted(signum, frame):
    raise SystemExit(f"job={job} signal={signum}; verify state before retrying")


for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, interrupted)
print(f"job={job} staging", flush=True)
try:
    result = ssh(f"""{docker} sh -ec 'umask 077; set -C; cat > {file}; sha256sum {file}'""", blob)
    check(result.split()[0].decode() == packed, "staging failed")
    current, current_tags = describe(a.instance)
    check(current_tags == tags and current["MetadataOptions"] == md, "target changed during upload")
    value = f"{job}:{int(time.time())+180}:{a.commit}:{a.sha256}:{packed}"
    tagged = True
    aws("ec2", "create-tags", "--resources", a.instance, "--tags", f"Key={tag},Value={value}")
    changed = True
    metadata("enabled")
    end = time.monotonic()+120
    marker = f"hub-update {a.tenant} {a.vm} {job} "
    while time.monotonic() < end:
        # Only the exact mTLS receipt may leave the server.
        receipt = ssh(f"sudo -n docker logs --since 4m {container} 2>&1 | grep -Fo -e '{marker}ok' "
                      f"-e '{marker}busy' -e '{marker}failed' -e '{marker}restored' | tail -1")
        if receipt:
            status = receipt.decode().strip().removeprefix(marker)
            break
        time.sleep(3)
finally:
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_IGN)
    print(f"job={job} receipt={status or 'unknown'} elapsed={time.monotonic()-start:.1f}s cleanup=pending", flush=True)
    try:
        if tagged:
            aws("ec2", "delete-tags", "--resources", a.instance, "--tags", f"Key={tag},Value={value}")
    finally:
        try:
            if changed:
                metadata("disabled")
        finally:
            ssh(f"{docker} rm -f -- {file}")
print(f"job={job} cleanup=complete total={time.monotonic()-start:.1f}s")
check(status == "ok", "update unconfirmed or declined; verify running commit before retrying")
PY
