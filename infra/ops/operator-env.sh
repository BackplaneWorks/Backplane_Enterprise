# shellcheck shell=bash
# Sourced by the operator scripts. Which account, host and network they act on
# is the operator's own record, so it comes from a private file, never from
# this repository. Point BPE_OPS_ENV at that file (see operator.env.example).
_bpe_env=${BPE_OPS_ENV:?set BPE_OPS_ENV to your operator settings file (infra/ops/operator.env.example)}
if [[ -L $_bpe_env || ! -f $_bpe_env || $(stat -c %u:%a "$_bpe_env") != "$UID:600" ]]; then
  echo "BPE_OPS_ENV must be a regular file of yours with mode 600" >&2
  exit 1
fi
set -a
# shellcheck disable=SC1090
source "$_bpe_env"
set +a
_bpe_shape() { # name regex: refuse a missing or malformed setting before anything runs
  [[ ${!1:-} =~ ^($2)$ ]] || { echo "operator setting $1 is missing or malformed" >&2; exit 1; }
}
_bpe_ip='[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'
_bpe_shape BPE_AWS_PROFILE '[A-Za-z0-9._-]+'
_bpe_shape BPE_AWS_REGION '[a-z]{2}-[a-z]+-[0-9]'
_bpe_shape BPE_AWS_ACCOUNT '[0-9]{12}'
_bpe_shape BPE_PROD_INSTANCE 'i-[0-9a-f]{17}'
_bpe_shape BPE_PROD_VOLUME 'vol-[0-9a-f]{17}'
_bpe_shape BPE_PROD_NAME '[A-Za-z0-9._-]+'
_bpe_shape BPE_PROD_IP "$_bpe_ip"
_bpe_shape BPE_PROD_PRIVATE_IP "$_bpe_ip"
_bpe_shape BPE_PROD_HOST '[a-z0-9.-]+'
_bpe_shape BPE_PROD_SSH_KEY '/[A-Za-z0-9._/-]+'
_bpe_shape BPE_BUILD_DIR '/[A-Za-z0-9._/-]+'
export AWS_PROFILE=$BPE_AWS_PROFILE AWS_REGION=$BPE_AWS_REGION AWS_DEFAULT_REGION=$BPE_AWS_REGION AWS_PAGER=''
