#!/usr/bin/env bash
# Linux, bwrap and Bun. No real home, provider, account, or network access.
set -euo pipefail
binary=$(realpath "${1:?usage: test-hub-busy.sh HUB SHA256}")
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "${2:?trusted digest required}"
timeout 35 bwrap --die-with-parent --unshare-all --new-session --clearenv \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --dir /etc --ro-bind /etc/alternatives /etc/alternatives \
  --ro-bind "$binary" /input --ro-bind "$(command -v bun)" /bun \
  --chdir /tmp --setenv HOME /tmp --setenv PATH /tmp:/usr/bin \
  --setenv BACKPLANE_NO_UPDATE 1 /bin/bash -eu <<'FIXTURE'
install -m 700 /input /tmp/hub
mkdir /tmp/home /tmp/proj
git init -q /tmp/proj
git -C /tmp/proj -c user.name=test -c user.email=test@example.invalid commit --allow-empty -qm init
cat >claude <<'MOCK'
#!/bin/sh
case "$1" in auth) echo '{"loggedIn":true}'; exit 0;; --version|-v) echo '2.1.352'; exit 0;; esac
sleep 4
MOCK
chmod +x claude
/tmp/hub --home /tmp/home --host 127.0.0.1 --port 3798 --no-tailscale --foreground >/dev/null 2>&1 &
cat >check.mjs <<'JS'
import {readFileSync} from 'node:fs';
const until = async (label, f) => {
  for (let i=0;i<120;i++) {
    try { const v=await f(); if (v) return v; } catch {}
    await Bun.sleep(70);
  }
  throw Error(label);
};
const busy = async () => {
  const r=await fetch('http://127.0.0.1:3798/hello');
  const buf=Buffer.from(await r.arrayBuffer());
  const pos=buf.indexOf(Buffer.from([100,98,117,115,121]));
  if (!r.ok || pos<0) throw Error('bad /hello');
  return buf[pos+5];
};
const event = type => readFileSync('home/events.jsonl','utf8').trim().split('\n').map(JSON.parse).find(x=>x.$===type && (type!=="ThreadCreated" || x.title==="busy fixture"));
await until('initial /hello',async()=>await busy()===0);
const ws = new WebSocket('ws://127.0.0.1:3798/ws?token='+readFileSync('home/token','utf8').trim());
await until('socket',()=>ws.readyState===1);
let id=1;
const send=(m,p)=>ws.send(JSON.stringify({id:id++,m,p}));
send('project.add',{path:'/tmp/proj'});
const project=(await until('project',()=>event('ProjectCreated'))).id;
send('thread.create',{project,title:'busy fixture',env:'local',provider:'claude'});
const thread=(await until('thread',()=>event('ThreadCreated'))).id;
send('turn.start',{thread,text:'synthetic fixture'});
await until('running turn',async()=>await busy()===1);
await Bun.sleep(1000);
if (await busy()!==1) throw Error('turn not sustained');
await until('turn ended',async()=>await busy()===0);
ws.close();
console.log('PASS: /hello busy=0 -> 1 (sustained 1s) -> 0');
JS
/bun check.mjs
FIXTURE
