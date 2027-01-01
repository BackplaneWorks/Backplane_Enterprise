#!/usr/bin/env python3
"""Boots a restored hub disk in a local VM. Needs KVM, qemu-system-x86, qemu-utils
and cloud-image-utils; no cloud account. Takes a few minutes:

    python3 infra/ops/hub-snapshots/test_restored_boot.py <ubuntu cloud image>

It runs the real cloud-init template, relay agent and bp-vm-cert-ensure.service
against a stand-in for the enrollment API with single-use tokens:

  first     a new hub enrolls and gets a home; then the power is cut
  restored  a copy of that disk boots as a new machine with the restore user data
  again     the restored machine is started again with ordinary user data
  control   the same copy without the restore line, to show what it is for

Not covered: EBS and EC2 themselves, the hub, and the relay's own checks.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BOAT = REPO / "infra/boat"
TIMEOUT = 420

PROBE = r"""#!/bin/bash
# Says on the console what this boot left behind; makes the home on the very first.
cloud-init status --wait >/dev/null 2>&1
home=/var/lib/backplane/home
if [ ! -e $home/data ]; then
  head -c 50000000 /dev/urandom >$home/data; sha256sum $home/data >$home/sum; sync
fi
c=/etc/backplane-boat/certs
say() { echo "PROBE $1=$2" >/dev/ttyS0; }
say instance "$(cloud-init query instance_id)"
say home "$(sha256sum -c --quiet $home/sum >/dev/null 2>&1 && sha256sum <$home/data | cut -c1-16)"
say ensure "$(systemctl show -P ConditionResult bp-vm-cert-ensure.service)"
# Empty when the file is missing or unreadable, never the hash of nothing.
hash_of() { local out; out=$("$@" 2>/dev/null) && [ -n "$out" ] && sha256sum <<<"$out" | cut -c1-16; }
say key "$(hash_of openssl pkey -in $c/device.key -pubout)"
say cert "$(hash_of openssl x509 -in $c/device.crt -pubkey -noout)"
say files "$(ls -la --time-style=+%T $c | awk 'NR>3 {print $5, $6, $7}' | paste -sd,)"
say end 1
"""


class Enrollment(ThreadingHTTPServer):
    """Signs a CSR for a token it has issued, once."""

    def __init__(self, work):
        super().__init__(("127.0.0.1", 0), Handler)
        self.work, self.tokens, self.lock = work, {}, threading.Lock()
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-subj", "/CN=test", "-days", "2", "-keyout", work / "ca.key", "-out", work / "ca.pem")

    def sign(self, token, csr):
        with self.lock:
            if self.tokens.get(token) != "issued":
                return None
            self.tokens[token] = "used"
            (self.work / "csr").write_text(csr)
            return run("openssl", "x509", "-req", "-in", self.work / "csr", "-CA", self.work / "ca.pem",
                       "-CAkey", self.work / "ca.key", "-CAcreateserial", "-days", "1")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cert = self.server.sign(body["enrollmentToken"], body["csrPem"])
        self.send_response(200 if cert else 401)
        self.end_headers()
        if cert:
            self.wfile.write(json.dumps({"certPem": cert, "caCertPem": (self.server.work / "ca.pem").read_text()}).encode())

    def log_message(self, *_):
        pass


def run(*cmd):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True).stdout


def indent(text, n=6):
    return "".join(" " * n + line for line in text.splitlines(True))


def image_data():
    """What the packer build puts into the image, as far as this test needs it."""
    files = {
        "/usr/local/bin/boat-relay-agent": ((BOAT / "agent/boat-relay-agent.sh").read_text(), "0755"),
        "/etc/systemd/system/bp-vm-cert-ensure.service": ((BOAT / "systemd/bp-vm-cert-ensure.service").read_text(), "0644"),
        "/usr/local/bin/probe": (PROBE, "0755"),
        "/etc/systemd/system/probe.service": (
            "[Unit]\nAfter=multi-user.target\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/probe\n"
            "[Install]\nWantedBy=graphical.target multi-user.target\n", "0644"),
    }
    out = "#cloud-config\nusers:\n  - name: boat\n    shell: /bin/bash\npackages: [jq]\npackage_update: true\nwrite_files:\n"
    for path, (text, mode) in files.items():
        out += f"  - path: {path}\n    permissions: '{mode}'\n    content: |\n{indent(text)}"
    return out + (
        "runcmd:\n  - [install, -d, -o, boat, -g, boat, /etc/backplane-boat]\n"
        "  - [systemctl, enable, bp-vm-cert-ensure.service, probe.service]\n"
        "  - 'echo PROBE end=1 >/dev/ttyS0'\n  - [cloud-init, clean, --logs]\n  - [sync]\n  - [poweroff]\n"
    )


def hub_data(port, token, restored):
    source = (REPO / "crates/bp-ent-relay/src/ec2_provisioner.rs").read_text()
    line = re.search(r'const RESTORED_BOOTCMD: &str =\s*"(.*)";', source).group(1).replace("\\n", "\n")
    values = {
        "restored_bootcmd}\n": line if restored else "",
        "hostname}": "hub",
        "relay_mtls_url}": "wss://10.0.2.2:9/v1/relay/boat/connect",
        "relay_mtls_api_url}": "https://10.0.2.2:9",
        "relay_api_url}": f"http://10.0.2.2:{port}",
        "tenant_id}": "11111111-1111-1111-1111-111111111111",
        "vm_id}": "22222222-2222-2222-2222-222222222222",
        "enrollment_token}": token,
    }
    text = (BOAT / "cloud-init/user-data.yaml.tmpl").read_text()
    for key, value in values.items():
        text = text.replace("${" + key, value)
    assert "${" not in text
    return text


def boot(work, name, disk, instance, user_data, cut=True):
    """Runs the machine until its probe is done, then cuts the power."""
    (work / "user-data").write_text(user_data)
    (work / "meta-data").write_text(f"instance-id: {instance}\n")
    run("cloud-localds", work / "seed.img", work / "user-data", work / "meta-data")
    log = work / f"{name}.log"
    vm = subprocess.Popen(
        ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "2048", "-display", "none", "-monitor", "none",
         "-serial", f"file:{log}", "-drive", f"file={disk},if=virtio,cache=writeback",
         "-drive", f"file={work / 'seed.img'},if=virtio,format=raw", "-nic", "user,model=virtio-net-pci"])
    try:
        deadline = time.monotonic() + TIMEOUT
        while "PROBE end=1" not in (text := log.read_text(errors="replace") if log.exists() else ""):
            if time.monotonic() > deadline or (cut and vm.poll() is not None):
                sys.exit(f"{name}: no answer from the machine\n{text[-4000:]}")
            time.sleep(1)
        if cut:
            vm.kill()
        vm.wait(TIMEOUT)
    finally:
        vm.kill()
    seen = dict(re.findall(r"PROBE (\w+)=([^\r\n]*)", text))
    print(f"{name:9} {seen}", flush=True)
    return seen


def main(image):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        api = Enrollment(work)
        threading.Thread(target=api.serve_forever, daemon=True).start()
        port = api.server_address[1]

        def token(name):
            api.tokens[name] = "issued"
            return name

        disk = work / "hub.qcow2"
        run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", os.path.abspath(image), disk, "12G")
        boot(work, "image", disk, "i-image", image_data(), cut=False)

        first = boot(work, "first", disk, "i-first", hub_data(port, token("t-first"), False))
        copies = {}
        for name in ("restored", "control"):
            copies[name] = work / f"{name}.qcow2"
            run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", disk, copies[name])
        restored = boot(work, "restored", copies["restored"], "i-second", hub_data(port, token("t-second"), True))
        again = boot(work, "again", copies["restored"], "i-second", hub_data(port, token("t-again"), False))
        control = boot(work, "control", copies["control"], "i-third", hub_data(port, token("t-third"), False))

        def paired(boot):
            return bool(boot["key"]) and boot["key"] == boot["cert"]

        checks = {
            "the first machine enrolled": paired(first) and api.tokens["t-first"] == "used",
            "the home is the same after the restore": bool(first["home"]) and restored["home"] == first["home"],
            "the restored machine is a new one": restored["instance"] != first["instance"],
            "only cloud-init enrolled it": restored["ensure"] == "no" and api.tokens["t-second"] == "used",
            "it has a new key that fits its certificate": paired(restored) and restored["key"] != first["key"],
            "started again, it keeps its certificate": paired(again) and again["key"] == restored["key"] and again["ensure"] == "yes",
            "started again, its home is the same": again["home"] == first["home"],
            "without the line, both would have run": control["ensure"] == "yes" and paired(control) and api.tokens["t-third"] == "used",
        }
        for what, ok in checks.items():
            print("ok  " if ok else "FAIL", what)
        print("tokens", api.tokens)
        sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
