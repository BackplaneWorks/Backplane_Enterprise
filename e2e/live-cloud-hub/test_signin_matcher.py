#!/usr/bin/env python3
"""Sanitized unit tests for e2e/live-cloud-hub/signin.py's 0.17.3 (db348cb726) panel matcher & redaction.

Uses synthetic fixtures only — zero network, zero real credentials, zero real URLs or codes.
"""
import importlib.util
import json
import os
import unittest

SIGNIN_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signin.py")
spec = importlib.util.spec_from_file_location("signin", SIGNIN_PATH)
signin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signin)


def sample_0173_page(link="p1", claude_running=False, codex_running=False, agy_running=False, unreachable=False, strip_header_close=True):
    """Build a sanitized 0.17.3 (`db348cb726`) `machines.page` payload matching `machinespage.rs:124-125` & `signin_there.rs`."""
    header_buttons = [
        {"label": "Check again", "action": "machine-signin-open", "value": link, "on": False},
        {"label": "Open a terminal there", "action": "machine-terminal-open", "value": link, "on": False},
    ]
    if not strip_header_close:
        header_buttons.append({"label": "Close", "action": "machine-signin-close", "value": link, "on": False})
    rows = [
        {
            "label": "Cloud Hub",
            "note": "Online",
            "buttons": [{"label": "Close", "action": "machine-signin-close", "value": link, "on": False}],
        },
        {
            "label": "Agents on synthetic-hub",
            "note": "Each agent signs in once on synthetic-hub.",
            "buttons": header_buttons,
        },
    ]
    if unreachable:
        rows.append({
            "label": "Could not reach it",
            "note": "timeout",
            "tone": "bad",
            "buttons": [{"label": "Try again", "action": "machine-signin-open", "value": link, "on": True}],
        })
        return {"rows": rows}

    # Synced Claude row (must NOT be misclassified as machine provider)
    rows.append({
        "label": "Claude on all your machines",
        "note": "Recommended: approve Claude once.",
        "provider": "claude",
        "scope": "synced",
        "phase": "installed",
        "buttons": [{"label": "Sign in Claude everywhere", "action": "machine-signin-sync", "value": "", "on": True}],
    })

    # Machine-scoped Claude row
    if claude_running:
        rows.append({
            "label": "Claude: signing in on synthetic-hub",
            "note": "1. Open the link and sign in. SECRET_NOTE_SENTINEL",
            "provider": "claude",
            "scope": "machine",
            "phase": "oauth",
            "buttons": [
                {"label": "Open the link", "action": "open-url", "value": "https://claude.example.invalid/oauth?token=SENSITIVE_TOKEN_123", "on": True},
                {"label": "Copy the link", "action": "copy", "value": "https://claude.example.invalid/oauth?token=SENSITIVE_TOKEN_123", "on": False},
                {"label": "Send", "action": "secret-save", "value": f"@signin\x1f{link}\x1fclaude", "on": False},
                {"label": "Stop", "action": "machine-signin-stop", "value": f"{link}\x1fclaude", "on": False},
            ],
        })
    else:
        rows.append({
            "label": "Claude",
            "note": "Installed on synthetic-hub (2.1.352), not signed in.",
            "provider": "claude",
            "scope": "machine",
            "phase": "installed",
            "buttons": [{"label": "Sign in", "action": "machine-signin", "value": f"{link}\x1fclaude", "on": False}],
        })

    # Machine-scoped Codex row (device-code flow)
    if codex_running:
        rows.append({
            "label": "Codex: signing in on synthetic-hub",
            "note": "Enter device code.",
            "provider": "codex",
            "scope": "machine",
            "phase": "device-code",
            "deviceCode": "SYNTH-9999",
            "buttons": [
                {"label": "Open the link", "action": "open-url", "value": "https://auth.example.invalid/codex/device?code=SYNTH-9999", "on": True},
                {"label": "Copy the link", "action": "copy", "value": "https://auth.example.invalid/codex/device?code=SYNTH-9999", "on": False},
                {"label": "Copy the code", "action": "copy", "value": "SYNTH-9999", "on": False},
                {"label": "Stop", "action": "machine-signin-stop", "value": f"{link}\x1fcodex", "on": False},
            ],
        })
    else:
        rows.append({
            "label": "Codex",
            "note": "Installed on synthetic-hub (0.170.0), not signed in.",
            "provider": "codex",
            "scope": "machine",
            "phase": "installed",
            "buttons": [{"label": "Sign in", "action": "machine-signin", "value": f"{link}\x1fcodex", "on": False}],
        })

    # Machine-scoped Antigravity (agy) row (interactive PTY flow)
    if agy_running:
        rows.append({
            "label": "Antigravity: signing in on synthetic-hub",
            "note": "Complete sign-in in the terminal below on synthetic-hub.",
            "provider": "agy",
            "scope": "machine",
            "phase": "signing-in",
            "signinTerm": {
                "link": link,
                "provider": "agy",
                "key": f"{link}~agy",
                "machineName": "synthetic-hub",
                "title": "Antigravity",
            },
            "buttons": [
                {"label": "Open terminal", "action": "machine-signin-term", "value": f"{link}\x1fagy", "on": True},
                {"label": "Stop", "action": "machine-signin-stop", "value": f"{link}\x1fagy", "on": False},
            ],
        })
    else:
        rows.append({
            "label": "Antigravity",
            "note": "Installed on synthetic-hub (1.6.1), not signed in.",
            "provider": "agy",
            "scope": "machine",
            "phase": "installed",
            "buttons": [{"label": "Sign in", "action": "machine-signin", "value": f"{link}\x1fagy", "on": False}],
        })

    # Absent provider
    rows.append({
        "label": "Grok",
        "note": "Not installed on synthetic-hub.",
        "provider": "grok",
        "scope": "machine",
        "phase": "absent",
        "buttons": [{"label": "Install there", "action": "machine-signin-install", "value": f"{link}\x1fgrok", "on": False}],
    })
    return {"sections": [{"rows": rows}]}


class TestSigninMatcher(unittest.TestCase):
    def test_panel_detected_by_action_ids_not_label(self):
        # machinespage.rs:125 layout (close on machine row, stripped from panel header)
        page = sample_0173_page(link="p1", strip_header_close=True)
        p = signin.panel_rows(page, "p1")
        self.assertIsNotNone(p)
        self.assertEqual(p[0]["label"], "Agents on synthetic-hub")
        # standalone signin_there::rows layout (open + close on header row)
        page2 = sample_0173_page(link="p1", strip_header_close=False)
        p2 = signin.panel_rows(page2, "p1")
        self.assertIsNotNone(p2)
        self.assertEqual(p2[0]["label"], "Agents on synthetic-hub")
        # Fails closed for wrong link, closed panel (only open button, no close), or empty page
        self.assertIsNone(signin.panel_rows(page, "other-link"))
        self.assertIsNone(signin.panel_rows({"rows": [{"label": "Hub", "buttons": [{"action": "machine-signin-open", "value": "p1"}]}]}, "p1"))
        self.assertIsNone(signin.panel_rows({"rows": []}, "p1"))

    def test_unreachable_panel_fails_closed(self):
        page = sample_0173_page(link="p1", unreachable=True)
        p = signin.panel_rows(page, "p1")
        self.assertIsNotNone(p)
        self.assertTrue(signin.is_panel_unreachable(p, "p1"))
        self.assertEqual(signin.extract_machine_providers(p, "p1"), {})

    def test_extracts_machine_providers_and_skips_synced_row(self):
        page = sample_0173_page(link="p1")
        p = signin.panel_rows(page, "p1")
        self.assertFalse(signin.is_panel_unreachable(p, "p1"))
        provs = signin.extract_machine_providers(p, "p1")
        self.assertEqual(sorted(provs.keys()), ["agy", "claude", "codex", "grok"])
        # Claude must be the machine row, not the synced row
        self.assertEqual(provs["claude"]["scope"], "machine")
        self.assertTrue(signin.is_provider_installed(provs["claude"], "p1", "claude"))
        self.assertTrue(signin.is_provider_installed(provs["codex"], "p1", "codex"))
        self.assertTrue(signin.is_provider_installed(provs["agy"], "p1", "agy"))
        self.assertFalse(signin.is_provider_installed(provs["grok"], "p1", "grok"))

    def test_oauth_device_code_and_pty_mechanisms_with_redaction(self):
        page = sample_0173_page(link="p1", claude_running=True, codex_running=True, agy_running=True)
        p = signin.panel_rows(page, "p1")
        provs = signin.extract_machine_providers(p, "p1")

        # Claude OAuth
        self.assertTrue(signin.is_signin_running(provs["claude"], "p1", "claude"))
        kind, info = signin.signin_mechanism(provs["claude"], "p1", "claude")
        self.assertEqual(kind, "oauth")
        self.assertEqual(info, {"host": "claude.example.invalid", "has_code": False})

        # Codex device-code
        self.assertTrue(signin.is_signin_running(provs["codex"], "p1", "codex"))
        kind, info = signin.signin_mechanism(provs["codex"], "p1", "codex")
        self.assertEqual(kind, "oauth")
        self.assertEqual(info, {"host": "auth.example.invalid", "has_code": True})

        # Antigravity (agy) interactive PTY
        self.assertTrue(signin.is_signin_running(provs["agy"], "p1", "agy"))
        kind, info = signin.signin_mechanism(provs["agy"], "p1", "agy")
        self.assertEqual(kind, "pty")
        self.assertEqual(info, {"has_term": True})

        # Redaction invariant: no URL, token, device code, or raw note ever appears in summaries or mechanism info
        for pid in ("claude", "codex", "agy"):
            blob = json.dumps(signin.redacted_row_summary(provs[pid])) + json.dumps(signin.signin_mechanism(provs[pid], "p1", pid))
            for forbidden in ("SENSITIVE_TOKEN_123", "SYNTH-9999", "SECRET_NOTE_SENTINEL", "https://", "p1~agy"):
                self.assertNotIn(forbidden, blob)


if __name__ == "__main__":
    unittest.main()
