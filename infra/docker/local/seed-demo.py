#!/usr/bin/env python3
"""Idempotently seed a realistic hardware board (PCB/Schematic SVGs, STEP, SolidCraft .sc) in acme."""

import io
import json
import os
import urllib.error
import urllib.request
import zipfile

TOKENS_PATH = os.environ.get("BP_TOKENS_FILE", "/tmp/bp-ent-local/tokens.json")

PCB_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 50" width="80mm" height="50mm">
  <rect x="0" y="0" width="80" height="50" rx="2" fill="#0d3b26" stroke="#22c55e" stroke-width="0.4"/>
  <rect x="14" y="14" width="12" height="12" fill="#1f2937" stroke="#f59e0b" stroke-width="0.3"/>
  <rect x="46" y="16" width="8" height="8" fill="#1f2937" stroke="#f59e0b" stroke-width="0.3"/>
  <rect x="6" y="20" width="4" height="2" fill="#d97706"/>
  <path d="M26 20 H46 M10 21 H14" stroke="#ef4444" stroke-width="0.45" fill="none"/>
  <circle cx="4" cy="4" r="1.6" fill="none" stroke="#eab308" stroke-width="0.35"/>
  <circle cx="76" cy="4" r="1.6" fill="none" stroke="#eab308" stroke-width="0.35"/>
  <circle cx="4" cy="46" r="1.6" fill="none" stroke="#eab308" stroke-width="0.35"/>
  <circle cx="76" cy="46" r="1.6" fill="none" stroke="#eab308" stroke-width="0.35"/>
</svg>
"""

SCH_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 70" width="120mm" height="70mm">
  <rect x="2" y="2" width="116" height="66" fill="#fffdf7" stroke="#334155" stroke-width="0.5"/>
  <rect x="40" y="20" width="32" height="26" fill="#fef3c7" stroke="#991b1b" stroke-width="0.5"/>
  <text x="56" y="34" font-size="4" text-anchor="middle" fill="#1e293b">U1 MCU</text>
  <line x1="20" y1="28" x2="40" y2="28" stroke="#15803d" stroke-width="0.5"/>
  <line x1="72" y1="33" x2="96" y2="33" stroke="#15803d" stroke-width="0.5"/>
  <text x="16" y="27" font-size="3" fill="#0f172a">+3V3</text>
  <text x="98" y="34" font-size="3" fill="#0f172a">CAN_TX</text>
</svg>
"""

STEP_MODEL = b"""ISO-10303-21;
HEADER;
FILE_DESCRIPTION(('Backplane Demo Controller'),'2;1');
FILE_NAME('demo-controller.step','2026-11-30T00:00:00',('Backplane'),('Backplane'),'','','');
FILE_SCHEMA(('AUTOMOTIVE_DESIGN'));
ENDSEC;
DATA;
#1=APPLICATION_CONTEXT('automotive design');
ENDSEC;
END-ISO-10303-21;
"""


def build_solidcraft_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"format": "solidcraft", "version": "0.50.0", "part": "enclosure"}))
        zf.writestr("model.sc", "// Backplane demo controller enclosure\nbox(84, 54, 18)\n")
    return buf.getvalue()


def api_req(api: str, token: str, method: str, path: str, data=None, ctype="application/json"):
    headers = {"Authorization": f"Bearer {token}", "x-bp-csrf": "1"}
    body = None
    if data is not None:
        headers["Content-Type"] = ctype
        body = data if isinstance(data, (bytes, bytearray)) else json.dumps(data).encode("utf-8")
    req = urllib.request.Request(f"{api}{path}", data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return e.code, raw.decode("utf-8", errors="replace")


def main():
    tokens = json.loads(open(TOKENS_PATH, encoding="utf-8").read())
    api = tokens["apiUrl"]
    eng_tok = tokens["acme"]["engineer"]

    st, boards = api_req(api, eng_tok, "GET", "/v1/boards")
    assert st == 200, (st, boards)
    board = next((b for b in boards if b["slug"] == "demo-controller"), None)
    if not board:
        st, board = api_req(
            api,
            eng_tok,
            "POST",
            "/v1/boards",
            {
                "name": "Demo Controller",
                "slug": "demo-controller",
                "description": "Local demo controller board with KiCad SVG, STEP, and SolidCraft artifacts",
                "widthMm": 80.0,
                "heightMm": 50.0,
                "layerCount": 4,
            },
        )
        assert st == 201, (st, board)

    bid = board["id"]
    st, detail = api_req(api, eng_tok, "GET", f"/v1/boards/{bid}")
    assert st == 200, (st, detail)
    revs = detail.get("revisions") or []
    if not revs:
        st, rev = api_req(
            api,
            eng_tok,
            "POST",
            f"/v1/boards/{bid}/revisions",
            {
                "tag": "v1.0",
                "commitSha": "deadbeef1234",
                "summary": "Initial demo controller layout with enclosure",
                "components": [
                    {"refdes": "U1", "mpn": "STM32G431CBU6", "xMm": 20.0, "yMm": 20.0, "widthMm": 7.0, "heightMm": 7.0, "layer": "F.Cu", "packageName": "UFQFN-48"},
                    {"refdes": "U2", "mpn": "TCAN1044VDRQ1", "xMm": 50.0, "yMm": 20.0, "widthMm": 5.0, "heightMm": 4.0, "layer": "F.Cu", "packageName": "SOIC-8"},
                    {"refdes": "R1", "mpn": "RC0603FR-0710KL", "xMm": 8.0, "yMm": 21.0, "widthMm": 1.6, "heightMm": 0.8, "layer": "F.Cu", "packageName": "0603"},
                ],
                "bom": [
                    {"mpn": "STM32G431CBU6", "quantity": 1, "refdes": ["U1"]},
                    {"mpn": "TCAN1044VDRQ1", "quantity": 1, "refdes": ["U2"]},
                    {"mpn": "RC0603FR-0710KL", "quantity": 1, "refdes": ["R1"]},
                ],
            },
        )
        assert st == 201, (st, rev)
        rev_id = rev["id"]
    else:
        rev_id = revs[0]["id"]

    artifacts = [
        ("pcb_svg", "", "image/svg+xml", PCB_SVG),
        ("schematic_svg", "Main", "image/svg+xml", SCH_SVG),
        ("model_step", "demo-controller.step", "application/step", STEP_MODEL),
        ("solidcraft", "enclosure.sc", "application/zip", build_solidcraft_zip()),
    ]
    for kind, name, ctype, data in artifacts:
        q = f"?name={name}" if name else ""
        st, res = api_req(api, eng_tok, "PUT", f"/v1/boards/{bid}/revisions/{rev_id}/artifacts/{kind}{q}", data=data, ctype=ctype)
        assert st == 200, (kind, st, res)

    print(f"seeded demo-controller ({bid}) rev {rev_id} with {len(artifacts)} artifacts")


if __name__ == "__main__":
    main()
