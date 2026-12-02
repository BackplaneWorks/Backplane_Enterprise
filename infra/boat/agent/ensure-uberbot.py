#!/usr/bin/env python3
"""Gives a new Cloud Hub its Uberbot, once.

A hub makes its Uberbot during setup at the computer it runs on; a phone cannot ask for one. A Cloud Hub has nobody at
it, so this does that one step for it: over the hub's own local socket, with the hub's own token, it asks for a bot
named Bub that is the Uberbot. It runs at every start of the machine and does nothing once the hub's home carries its
mark, so a person who later renames or replaces their Uberbot keeps what they chose.

  ensure-uberbot.py --home /var/lib/backplane/home --port 3798 [--name Bub]

Exit 0: made now or made before. Exit 1: the hub did not come up or refused (systemd tries again).
"""
import argparse, base64, json, os, socket, struct, sys, time, urllib.parse


def connect(port, token):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    path = "/ws?view=1&mobile=1&token=" + urllib.parse.quote(token)
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        got = s.recv(1)
        if not got: raise OSError("the hub closed the connection")
        head += got
    if b" 101 " not in head.split(b"\r\n", 1)[0]: raise OSError("the hub refused the socket: " + head.split(b"\r\n", 1)[0].decode("latin1"))
    return s


def read_exact(s, n):
    out = b""
    while len(out) < n:
        got = s.recv(n - len(out))
        if not got: raise OSError("the hub closed the connection")
        out += got
    return out


def frame(s):
    """One whole message from the hub: (opcode, body). Pings are answered by nobody here; the wait is short."""
    body, first = b"", None
    while True:
        b0, b1 = read_exact(s, 2)
        n = b1 & 0x7F
        if n == 126: n = struct.unpack(">H", read_exact(s, 2))[0]
        elif n == 127: n = struct.unpack(">Q", read_exact(s, 8))[0]
        mask = read_exact(s, 4) if b1 & 0x80 else b""
        data = read_exact(s, n)
        if mask: data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        if b0 & 0x0F in (8, 9, 10):
            if b0 & 0x0F == 8: raise OSError("the hub closed the socket")
            continue
        if first is None: first = b0 & 0x0F
        body += data
        if b0 & 0x80: return first, body


def send(s, obj):
    data, mask = json.dumps(obj).encode(), os.urandom(4)
    n = len(data)
    head = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n))
    s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def ask(s, rid, method, params):
    """The hub's answer to one request: True, or the text it refused with. Its frames are CBOR maps with numbered keys;
    a reply carries the request's id as a text (key 2), then whether it was done (key 5: true or false) and, when it
    was not, why (key 6, a text). A text in CBOR is its own bytes, so the id is found as written."""
    send(s, {"id": rid, "m": method, "p": params})
    end, want = time.time() + 30, str(rid).encode()
    while time.time() < end:
        op, body = frame(s)
        at = body.find(want)
        if at < 0: continue
        rest = body[at + len(want):]
        if rest[:2] == b"\x05\xf5": return True
        if rest[:2] != b"\x05\xf4": continue
        why = rest[2:]
        if why[:1] == b"\x06": why = why[2:] if why[1:2] < b"\x78" else why[3:] if why[1:2] == b"\x78" else why[4:]
        return why[:160].decode("utf-8", "replace") or "refused"
    return "no answer"


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--home", required=True); a.add_argument("--port", type=int, required=True)
    a.add_argument("--name", default="Bub"); a.add_argument("--wait", type=int, default=120)
    o = a.parse_args()
    mark = os.path.join(o.home, "uberbot-made")
    if os.path.exists(mark):
        print("ensure-uberbot: made before"); return 0
    end, why = time.time() + o.wait, "the hub is not up"
    while time.time() < end:
        try:
            token = open(os.path.join(o.home, "token")).read().strip()
            s = connect(o.port, token)
        except OSError as e:
            why = str(e); time.sleep(2); continue
        try:
            s.settimeout(30)
            rid = (1 << 47) + int.from_bytes(os.urandom(4), "big")
            got = ask(s, rid, "bots.create", {"name": o.name, "uber": True})
        except OSError as e:
            why = str(e); time.sleep(2); continue
        finally:
            s.close()
        if got is not True and "already exists" in got:
            got = True  # made by a start that was cut before it left its mark
        if got is True:
            with open(mark, "w") as f: f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ\n", time.gmtime()))
            print(f"ensure-uberbot: {o.name} is this hub's Uberbot"); return 0
        why = got; break
    print(f"ensure-uberbot: not made: {why}", file=sys.stderr); return 1


if __name__ == "__main__":
    sys.exit(main())
