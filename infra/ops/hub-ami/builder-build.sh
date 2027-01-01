#!/bin/bash
set -euo pipefail
exec > >(tee -a /var/log/bpe-build.log) 2>&1
export HOME=/root PATH=/root/.cargo/bin:/snap/bin:$PATH
export BACKPLANE_COMMIT=${BP_COMMIT:?}; BV=${BP_COMMIT:0:10}; EV=${ENT_COMMIT:?}; EV=${EV:0:8}
B=${BPE_BUCKET:?}
cd /build/bp/native/host && time cargo build --release --locked --bin backplane-hub &
h=$!
cd /build/bp/native/guard && time cargo build --release --locked &
g=$!
cd /build/ent && time cargo build --release --locked -p bp-ent-relay --bin bp-ent-relay &
r=$!
wait $h; wait $g; wait $r
O=/build/out; rm -rf $O; mkdir -p $O/backplane-hub/$BV $O/backplane/$BV $O/bp-ent-relay/$EV
cp /build/bp/native/host/target/release/backplane-hub $O/backplane-hub/$BV/backplane-hub-$BV-linux-x86_64
cp /build/bp/native/guard/target/release/backplane $O/backplane/$BV/backplane-$BV-linux-x86_64
cp /build/ent/target/release/bp-ent-relay $O/bp-ent-relay/$EV/bp-ent-relay-$EV-linux-x86_64
cd $O && find . -type f -exec sha256sum {} \; | tee SHA256SUMS
for f in $(find . -type f -name '*-linux-x86_64'); do echo "$f $(objdump -T $f | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -1)"; done
aws s3 rm $B/artifacts/ --recursive --only-show-errors || true
aws s3 cp $O $B/artifacts/ --recursive --only-show-errors
echo BUILD-DONE
