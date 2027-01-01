#!/usr/bin/env bash
# Synthetic Docker responses only. No daemon, cloud credentials or live data.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH"
cat > "$tmp/docker" <<'PY'
#!/usr/bin/env python3
import json, os, sys
mode = os.environ.get("CASE")
app = dict(BP_INSECURE_COOKIES="0", BP_VM_PROVISIONER="manual",
           BP_VM_ALWAYS_ON_RESTART="1", PASSWORD="private-test-value")
if mode == "both-missing": del app["BP_VM_PROVISIONER"]
if sys.argv[1] == "compose":
    if "--no-interpolate" in sys.argv:
        assert "services:" in sys.stdin.read()
    else:
        if mode == "added" and "docker-compose.yml" in sys.argv: del app["PASSWORD"]
        if mode == "server-lost": app["LOCAL"] = "private-test-value"
        if mode == "old-only" and "docker-compose.yml" in sys.argv: app["OLD"] = "private-test-value"
        if mode == "candidate-only" and "proposed" in sys.argv: app["NEW"] = "private-test-value"
        if mode == "server-only": app["EXTRA"] = "private-test-value"
        if mode == "repo-only": del app["PASSWORD"]
        if mode == "cookies": app["BP_INSECURE_COOKIES"] = "1"
        if mode == "mock": app["BP_VM_PROVISIONER"] = "mock"
        if mode == "ec2": app["BP_VM_PROVISIONER"] = "ec2"
        if mode == "pin-before": app["BP_VM_ALWAYS_ON_RESTART"] = "0"
    print(json.dumps({"services":{"app":{"environment":app}}}))
elif sys.argv[1] == "inspect":
    if mode == "server-lost" and sys.argv[-1] == "old": app["LOCAL"] = "private-test-value"
    if sys.argv[-1] == "new":
        if mode == "lost": del app["PASSWORD"]
        if mode == "changed": app["PASSWORD"] = "private-test-change"
        if mode == "pin-after": app["BP_VM_ALWAYS_ON_RESTART"] = "0"
    print(json.dumps([k+"="+v for k,v in app.items()]))
elif sys.argv[1] == "exec":
    assert sys.argv[2:] == ["new","printenv","BP_VM_ALWAYS_ON_RESTART"]
    print("0" if mode == "pin-exec" else "1")
else:
    sys.exit(1)
PY
chmod +x "$tmp/docker"
sha=$(git rev-parse HEAD)
check() {
    export CASE=$1
    BPE_RELEASE_ALLOW_ONE_SIDED=${3:-} BPE_RELEASE_ALLOW_CHANGED=${4:-} bash infra/ops/release-settings.sh production "$sha" > "$tmp/manifest"
    if (
        # shellcheck disable=SC1091
        source "$tmp/manifest"
        settings_guard "${5:-apply}" settings_before production "$sha" old proposed env &&
            settings_guard "${5:-apply}" settings_after new
    ) >"$tmp/result" 2>&1; then
        [[ $2 == pass ]] || { echo "Unexpected success: $1"; exit 1; }
    else
        [[ $2 != pass ]] && grep -Fq "$2" "$tmp/result" || { echo "Wrong refusal: $1"; exit 1; }
    fi
    if grep -q private-test "$tmp/result"; then echo "Value leaked: $1"; exit 1; fi
}
check unchanged pass
check old-only OLD
check candidate-only NEW
check both-missing BP_VM_PROVISIONER
check unchanged "Invalid app setting name" 'PASSWORD=private-test-value'
check server-only EXTRA
check repo-only PASSWORD
check server-only pass EXTRA
check repo-only pass PASSWORD
check lost PASSWORD
check changed PASSWORD
check changed pass "" PASSWORD
check lost pass "" PASSWORD
grep -q "Waived after settings: PASSWORD" "$tmp/result"
check added pass
check server-lost "Unexpected app settings: LOCAL" LOCAL
check server-lost pass LOCAL LOCAL
grep -q "Waived before settings: LOCAL" "$tmp/result"
grep -q "Waived after settings: LOCAL" "$tmp/result"
check server-only EXTRA "" EXTRA
for scenario in server-lost changed pin-before pin-after pin-exec mock; do
    check "$scenario" pass "" "" rollback
    grep -q "WARNING: rollback" "$tmp/result"
done
check cookies BP_INSECURE_COOKIES BP_INSECURE_COOKIES
check mock BP_VM_PROVISIONER BP_VM_PROVISIONER
check ec2 BP_VM_AMI_ID
for scenario in pin-before pin-after pin-exec; do
    check "$scenario" BP_VM_ALWAYS_ON_RESTART BP_VM_ALWAYS_ON_RESTART
done
echo "Settings tests passed"
