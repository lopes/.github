"""Unit tests for scripts/cloudflare-edge.py (Python stdlib unittest, zero external deps)."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path


def _load_module():
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "cloudflare-edge.py"
    spec = importlib.util.spec_from_file_location("cloudflare_edge", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cloudflare_edge"] = mod
    spec.loader.exec_module(mod)
    return mod


edge = _load_module()


class CloudflareEdgeTests(unittest.TestCase):
    def test_load_env_populates_missing_vars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "# comment\n"
                'SYNTHETIC_TEST_TOKEN_000000="value_from_env"\n'
                "SYNTHETIC_TEST_EXISTING_000000=ignored\n",
                encoding="utf-8",
            )
            old_tok = os.environ.pop("SYNTHETIC_TEST_TOKEN_000000", None)
            old_exist = os.environ.get("SYNTHETIC_TEST_EXISTING_000000")
            os.environ["SYNTHETIC_TEST_EXISTING_000000"] = "kept"
            try:
                edge.load_env(root)
                self.assertEqual(os.environ["SYNTHETIC_TEST_TOKEN_000000"], "value_from_env")
                self.assertEqual(os.environ["SYNTHETIC_TEST_EXISTING_000000"], "kept")
            finally:
                os.environ.pop("SYNTHETIC_TEST_TOKEN_000000", None)
                if old_tok is not None:
                    os.environ["SYNTHETIC_TEST_TOKEN_000000"] = old_tok
                if old_exist is None:
                    os.environ.pop("SYNTHETIC_TEST_EXISTING_000000", None)
                else:
                    os.environ["SYNTHETIC_TEST_EXISTING_000000"] = old_exist

    def test_fold_history_merges_daily_and_adaptive_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = edge.EdgePaths.resolve(root=Path(tmp))
            snap: dict[str, object] = {
                "window": {"until": "2026-11-05T12:00:00Z"},
                "queries": [
                    {
                        "name": "daily_totals",
                        "data": {
                            "viewer": {
                                "zones": [
                                    {
                                        "httpRequests1dGroups": [
                                            {
                                                "dimensions": {"date": "2026-11-04"},
                                                "sum": {
                                                    "requests": 1000,
                                                    "pageViews": 250,
                                                    "bytes": 50000,
                                                },
                                                "uniq": {"uniques": 120},
                                            },
                                            {
                                                "dimensions": {"date": "2026-11-05"},
                                                "sum": {
                                                    "requests": 50,
                                                    "pageViews": 10,
                                                    "bytes": 1000,
                                                },
                                                "uniq": {"uniques": 5},
                                            },
                                        ]
                                    }
                                ]
                            }
                        },
                    },
                    {
                        "name": "by_country",
                        "data": {
                            "viewer": {
                                "zones": [
                                    {
                                        "httpRequestsAdaptiveGroups": [
                                            {
                                                "count": 400,
                                                "dimensions": {"clientCountryName": "BR"},
                                            }
                                        ]
                                    }
                                ]
                            }
                        },
                    },
                ],
            }

            self.assertEqual(edge.fold_history(paths, snap, dry_run=True), 0)
            self.assertFalse(paths.daily_csv.exists())

            self.assertEqual(edge.fold_history(paths, snap, dry_run=False), 0)
            daily_text = paths.daily_csv.read_text(encoding="utf-8")
            self.assertIn("2026-11-04,1000,250,50000,120", daily_text)
            self.assertNotIn("2026-11-05", daily_text)

            break_text = paths.break_csv.read_text(encoding="utf-8")
            self.assertIn("2026-11-05T12:00:00Z,country,BR,400", break_text)

    def test_check_drift_detects_match_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = edge.EdgePaths.resolve(root=Path(tmp))
            paths.cf_json.parent.mkdir(parents=True)
            paths.cf_json.write_text(
                """{
                  "pages_project": "example-site",
                  "preview_domain": "preview.example.com",
                  "dns_records": [
                    {
                      "name": "example.com",
                      "type": "CNAME",
                      "content": "target.example.com",
                      "proxied": true
                    }
                  ],
                  "zone_settings": {"early_hints": "off"},
                  "bot_management": {"enable_js": false},
                  "custom_firewall_rules": [],
                  "zero_trust_access": {"app_name": "Preview Gate"}
                }""",
                encoding="utf-8",
            )

            responses: dict[str, dict[str, object]] = {
                "/zones/Z1/dns_records?per_page=100": {
                    "result": [
                        {
                            "name": "example.com",
                            "type": "CNAME",
                            "content": "target.example.com",
                            "proxied": True,
                        }
                    ]
                },
                "/zones/Z1/settings/early_hints": {"result": {"value": "off"}},
                "/zones/Z1/bot_management": {"result": {"enable_js": False}},
                "/zones/Z1/rulesets/phases/http_request_firewall_custom/entrypoint": {
                    "result": {"rules": []}
                },
                "/accounts/A1/access/apps": {"result": [{"name": "Preview Gate"}]},
            }

            def fake_requester(
                path: str,
                token: str,
                method: str = "GET",
                payload: dict[str, object] | None = None,
            ) -> dict[str, object]:
                _ = (token, method, payload)
                return responses[path]

            rc_ok = edge.check_drift(
                paths,
                token="SYNTHETIC_TEST_TOKEN_000000",
                zone_id="Z1",
                account_id="A1",
                requester=fake_requester,
            )
            self.assertEqual(rc_ok, 0)

            responses["/zones/Z1/settings/early_hints"] = {"result": {"value": "on"}}
            rc_drift = edge.check_drift(
                paths,
                token="SYNTHETIC_TEST_TOKEN_000000",
                zone_id="Z1",
                account_id="A1",
                requester=fake_requester,
            )
            self.assertEqual(rc_drift, 2)

    def test_derive_probe_targets_and_https_guard(self) -> None:
        desired: dict[str, object] = {
            "pages_project": "demo-pages",
            "preview_domain": "preview.example.com",
            "dns_records": [
                {"name": "www.example.com", "type": "CNAME"},
                {"name": "example.com", "type": "CNAME"},
            ],
        }
        site, gated = edge._derive_probe_targets(desired)
        self.assertEqual(site, "https://example.com")
        self.assertEqual(gated, ["https://preview.example.com", "https://demo-pages.pages.dev"])

        with self.assertRaises(ValueError):
            edge._ensure_https("http://example.com")
        with self.assertRaises(ValueError):
            edge._ensure_https("ftp://example.com")


if __name__ == "__main__":
    unittest.main()
