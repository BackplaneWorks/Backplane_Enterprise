#!/usr/bin/env bash
# Generate a shell fragment from a reviewed commit, for the host switch.
# Only the app setting names travel from the checkout. Values stay on the host.
set -euo pipefail

# Variables are set by the generated fragment below.
# shellcheck disable=SC2154
settings_check() {
    python3 - "$settings_target" "$settings_keys" "${settings_one_sided}" "${settings_changed}" "$@" 3<<<"${settings_snapshot:-}" <<'PY'
import json, os, re, subprocess, sys

target, keys, one_sided, changed, mode, app, *args = sys.argv[1:]
pin = "BP_VM_ALWAYS_ON_RESTART"

def docker(*args):
    return subprocess.check_output(["docker", *args], stderr=subprocess.DEVNULL)

def names(items):
    if not all(re.fullmatch("[A-Za-z_][A-Za-z_0-9]*", k) for k in items):
        sys.exit("Invalid app setting name")
    return set(items)

def check_policy(env):
    if target != "production":
        return
    invalid = set()
    if env.get("BP_INSECURE_COOKIES") not in ("0", "false"):
        invalid.add("BP_INSECURE_COOKIES")
    backend = env.get("BP_VM_PROVISIONER")
    if backend not in ("ec2", "manual"):
        invalid.add("BP_VM_PROVISIONER")
    if backend == "ec2":
        for key in ("AWS_REGION", "AMI_ID", "SUBNET_ID", "SECURITY_GROUP_ID", "RELAY_MTLS_URL"):
            if not (env.get("BP_VM_" + key) or "").strip():
                invalid.add("BP_VM_" + key)
        if not any((env.get(k) or "").strip() for k in
                   ("BP_VM_RELAY_API_URL", "BP_API_BASE_URL", "BP_PUBLIC_ORIGIN")):
            invalid.add("BP_VM_RELAY_API_URL")
    if invalid:
        sys.exit("Invalid production settings: " + " ".join(sorted(invalid)))

try:
    allowed = one_sided if mode == "before" else changed
    exceptions = names(allowed.split(",")) if allowed else set()
    old = dict(s.split("=", 1) for s in json.load(os.fdopen(3)))
    if not old:
        sys.exit("Missing current app environment")
    if mode == "before":
        file, envfile = args
        diff = set()
        expected = names(keys.split(","))
        for template in ("docker-compose.yml", file):
            config = docker("compose", "--env-file", envfile, "-f", template, "config", "--format", "json")
            env = json.loads(config)["services"]["app"]["environment"]
            diff.update(names(env) - expected)
        diff.update(expected - names(env))
        if old.get(pin) == "1" and env.get(pin) != "1":
            sys.exit("Restart pin missing: " + pin)
    elif mode == "after":
        env = dict(s.split("=", 1) for s in json.loads(
            docker("inspect", "-f", "{{json .Config.Env}}", app)))
        diff = {k for k in names(old) if old[k] != env.get(k)}
        if old.get(pin) == "1":
            if env.get(pin) != "1" or docker("exec", app, "printenv", pin) != b"1\n":
                sys.exit("Restart pin lost: " + pin)
    else:
        sys.exit("Unknown release settings check")
    if diff & exceptions:
        print("Waived " + mode + " settings: " + " ".join(sorted(diff & exceptions)), file=sys.stderr)
    if diff - exceptions:
        sys.exit("Unexpected app settings: " + " ".join(sorted(diff - exceptions)))
    check_policy(env)
except Exception:
    sys.exit("Could not verify app settings")
PY
}

# shellcheck disable=SC2154
settings_before() {
    # environment, image tag, app container, proposed Compose, server env file
    [[ $1 == "$settings_target" && $2 == "$settings_revision" ]] || {
        echo "Settings manifest does not match target release" >&2
        return 1
    }
    settings_snapshot=$(docker inspect -f '{{json .Config.Env}}' "$3" 2>/dev/null) || return 1
    APP_TAG="$2" settings_check before "$3" "$4" "$5"
}

settings_after() { settings_check after "$1"; }

# A settings discrepancy must never put a failed release back in service
# when the operator is explicitly rolling it back.
settings_guard() {
    local action_name=$1
    shift
    if ! "$@"; then
        if [[ $action_name != rollback ]]; then return 1; fi
        echo "WARNING: rollback continuing despite settings check failure" >&2
    fi
}

case ${1:-} in
    production) template=infra/docker/docker-compose.yml ;;
    staging) template=infra/staging/docker-compose.yml ;;
    *) exit 2 ;;
esac
[[ ${2:-} =~ ^[a-f0-9]{8,40}$ ]]
keys=$(git show "$2:$template" | docker compose -p release-check -f - config --no-interpolate --format json 2>/dev/null |
    python3 -c 'import json,sys; print(",".join(sorted(json.load(sys.stdin)["services"]["app"]["environment"])))')
[[ -n $keys ]]
printf 'settings_target=%q\nsettings_revision=%q\nsettings_keys=%q\nsettings_one_sided=%q\nsettings_changed=%q\n' \
    "$1" "$2" "$keys" "${BPE_RELEASE_ALLOW_ONE_SIDED:-}" "${BPE_RELEASE_ALLOW_CHANGED:-}"
declare -f settings_check settings_before settings_after settings_guard
