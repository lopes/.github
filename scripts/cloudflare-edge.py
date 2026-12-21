#!/usr/bin/env python3
"""Cloudflare edge state reconciliation (drift/apply), GraphQL analytics, and live HTTP probes.

Zero external dependencies (Python 3.11+ stdlib only). Designed to be called either
locally against a repository's `.config/cloudflare/` directory or from CI via
`lopes/.github/.github/workflows/cloudflare-drift.yml`.

Exit codes for `audit --drift-only` and `apply`:
  0 = clean / no drift
  1 = runtime, API, config, or environment error
  2 = drift detected
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from typing import IO, cast

API_BASE = "https://api.cloudflare.com/client/v4"
GQL_URL = f"{API_BASE}/graphql"
DEFAULT_CONFIG_REL = ".config/cloudflare/cloudflare.json"
DEFAULT_METRICS_REL = ".config/cloudflare/metrics"
BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
)

Requester = Callable[[str, str, str, dict[str, object] | None], dict[str, object]]


@dataclass(frozen=True)
class EdgePaths:
    root: Path
    cf_json: Path
    metrics_dir: Path

    @property
    def daily_csv(self) -> Path:
        return self.metrics_dir / "traffic-history.csv"

    @property
    def break_csv(self) -> Path:
        return self.metrics_dir / "traffic-breakdowns.csv"

    @classmethod
    def resolve(
        cls,
        root: Path | None = None,
        config_path: Path | None = None,
        metrics_dir: Path | None = None,
    ) -> EdgePaths:
        base = (root or Path.cwd()).resolve()
        cfg = (
            config_path.resolve()
            if config_path is not None and config_path.is_absolute()
            else (base / config_path).resolve()
            if config_path is not None
            else (base / DEFAULT_CONFIG_REL).resolve()
        )
        mdir = (
            metrics_dir.resolve()
            if metrics_dir is not None and metrics_dir.is_absolute()
            else (base / metrics_dir).resolve()
            if metrics_dir is not None
            else (base / DEFAULT_METRICS_REL).resolve()
        )
        return cls(root=base, cf_json=cfg, metrics_dir=mdir)


def _display_path(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def load_env(repo_root: Path | None = None) -> None:
    base = (repo_root or Path.cwd()).resolve()
    env_path = base / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def _require_env(*names: str) -> dict[str, str]:
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        sys.stderr.write(f"error: missing required environment variable(s): {', '.join(missing)}\n")
        sys.exit(1)
    return {n: os.environ[n] for n in names}


def _ensure_https(url: str) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url!r}")
    return url


def cf_request(
    path: str,
    token: str,
    method: str = "GET",
    payload: dict[str, object] | None = None,
) -> dict[str, object]:
    url = _ensure_https(path if path.startswith("http") else f"{API_BASE}{path}")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "cloudflare-edge-cli/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # nosemgrep
            raw = resp.read().decode("utf-8")
            return cast("dict[str, object]", json.loads(raw))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {body}") from exc


def _load_desired_config(cf_json: Path) -> dict[str, object]:
    if not cf_json.exists():
        raise FileNotFoundError(f"Cloudflare config not found: {cf_json}")
    return cast("dict[str, object]", json.loads(cf_json.read_text(encoding="utf-8")))


def _derive_probe_targets(
    desired: dict[str, object], site_url: str | None = None
) -> tuple[str | None, list[str]]:
    resolved_site = site_url.rstrip("/") if site_url else None
    if not resolved_site:
        dns_records = cast("list[dict[str, object]]", desired.get("dns_records") or [])
        for rec in dns_records:
            name = str(rec.get("name") or "").strip()
            if name and not name.startswith(("www.", "preview.", "*.")):
                resolved_site = f"https://{name}"
                break

    gated_hosts: list[str] = []
    preview_domain = str(desired.get("preview_domain") or "").strip()
    if preview_domain:
        gated_hosts.append(f"https://{preview_domain}")
    pages_project = str(desired.get("pages_project") or "").strip()
    if pages_project:
        pages_host = f"https://{pages_project}.pages.dev"
        if pages_host not in gated_hosts:
            gated_hosts.append(pages_host)

    return resolved_site, gated_hosts


def check_drift(
    paths: EdgePaths,
    *,
    token: str,
    zone_id: str,
    account_id: str,
    apply_changes: bool = False,
    dry_run: bool = False,
    requester: Requester = cf_request,
) -> int:
    desired = _load_desired_config(paths.cf_json)
    cfg_label = _display_path(paths.cf_json, paths.root)
    drifts: list[str] = []

    dns_resp = requester(f"/zones/{zone_id}/dns_records?per_page=100", token, "GET", None)
    dns_list = cast("list[dict[str, object]]", dns_resp.get("result") or [])
    live_dns = {(str(r["name"]), str(r["type"])): r for r in dns_list}
    desired_dns = cast("list[dict[str, object]]", desired["dns_records"])
    for rec in desired_dns:
        key = (str(rec["name"]), str(rec["type"]))
        live = live_dns.get(key)
        if not live:
            drifts.append(f"DNS missing: {rec['type']} {rec['name']} -> {rec['content']}")
            continue
        if live.get("content") != rec["content"] or bool(live.get("proxied")) != bool(
            rec["proxied"]
        ):
            drifts.append(
                f"DNS mismatch on {rec['name']} ({rec['type']}): "
                f"live=({live.get('content')}, proxied={live.get('proxied')}) "
                f"desired=({rec['content']}, proxied={rec['proxied']})"
            )

    zone_settings = cast("dict[str, object]", desired["zone_settings"])
    for setting_id, expected_val in zone_settings.items():
        s_resp = requester(f"/zones/{zone_id}/settings/{setting_id}", token, "GET", None)
        s_result = cast("dict[str, object]", s_resp.get("result") or {})
        live_val = str(s_result.get("value"))
        if live_val != str(expected_val):
            if apply_changes and dry_run:
                print(
                    f"  [DRY-RUN] Would PATCH /zones/{zone_id}/settings/{setting_id}: "
                    f"{live_val!r} -> {expected_val!r}"
                )
            elif apply_changes:
                requester(
                    f"/zones/{zone_id}/settings/{setting_id}",
                    token,
                    "PATCH",
                    {"value": expected_val},
                )
                print(f"  FIXED zone_setting.{setting_id}: {live_val} -> {expected_val}")
            else:
                drifts.append(
                    f"zone_setting.{setting_id}: live={live_val!r}, desired={expected_val!r}"
                )

    bot_resp = requester(f"/zones/{zone_id}/bot_management", token, "GET", None)
    live_bot = cast("dict[str, object]", bot_resp.get("result") or {})
    desired_bot = cast("dict[str, object]", desired["bot_management"])
    bot_mismatches: dict[str, tuple[object, object]] = {}
    for k, expected_val in desired_bot.items():
        if live_bot.get(k) != expected_val:
            bot_mismatches[k] = (live_bot.get(k), expected_val)
    if bot_mismatches:
        if apply_changes and dry_run:
            print(f"  [DRY-RUN] Would PUT /zones/{zone_id}/bot_management: {bot_mismatches}")
        elif apply_changes:
            requester(f"/zones/{zone_id}/bot_management", token, "PUT", desired_bot)
            print(f"  FIXED bot_management: {list(bot_mismatches.keys())}")
        else:
            for k, (lv, ev) in bot_mismatches.items():
                drifts.append(f"bot_management.{k}: live={lv!r}, desired={ev!r}")

    try:
        fw_resp = requester(
            f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
            token,
            "GET",
            None,
        )
        fw_result = cast("dict[str, object]", fw_resp.get("result") or {})
        live_rules = cast("list[object]", fw_result.get("rules") or [])
    except RuntimeError as exc:
        if "404" in str(exc):
            live_rules = []
        else:
            raise

    desired_rules = cast("list[object]", desired["custom_firewall_rules"])
    if len(live_rules) != len(desired_rules):
        if apply_changes and dry_run:
            print(
                f"  [DRY-RUN] Would PUT /zones/{zone_id}/rulesets/phases/"
                "http_request_firewall_custom/entrypoint "
                f"({len(live_rules)} rule(s) -> {len(desired_rules)} rule(s))"
            )
        elif apply_changes:
            requester(
                f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
                token,
                "PUT",
                {"rules": desired_rules},
            )
            print("  FIXED custom_firewall_rules: reconciled ruleset")
        else:
            drifts.append(
                f"custom_firewall_rules: live has {len(live_rules)} rule(s), "
                f"desired {len(desired_rules)}"
            )

    apps_resp = requester(f"/accounts/{account_id}/access/apps", token, "GET", None)
    apps_list = cast("list[dict[str, object]]", apps_resp.get("result") or [])
    target_app = cast("dict[str, object]", desired["zero_trust_access"])
    matching_apps = [a for a in apps_list if a.get("name") == target_app["app_name"]]
    if not matching_apps:
        drifts.append(f"zero_trust_access: app {target_app['app_name']!r} not found")

    if drifts:
        print("DRIFT DETECTED:")
        for d in drifts:
            print(f"  - {d}")
        return 2

    if apply_changes and dry_run:
        print(
            f"[DRY-RUN] Credentials verified; zone matches {cfg_label} "
            "(or changes previewed above)."
        )
    else:
        print(f"OK: No drift — live zone matches {cfg_label}")
    return 0


def _gql_query(
    name: str, query: str, variables: dict[str, object], token: str
) -> dict[str, object]:
    try:
        resp = cf_request(
            GQL_URL,
            token,
            method="POST",
            payload={"query": query, "variables": variables},
        )
    except (RuntimeError, urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"  ! {name}: request failed ({exc})\n")
        return {"name": name, "error": str(exc)}
    errors = cast("list[dict[str, object]] | None", resp.get("errors"))
    if errors:
        msg = "; ".join(str(err.get("message", err)) for err in errors)
        sys.stderr.write(f"  ! {name}: {msg}\n")
        return {"name": name, "error": errors}
    sys.stderr.write(f"  + {name}\n")
    return {"name": name, "data": resp.get("data")}


def fold_history(paths: EdgePaths, snap: dict[str, object], *, dry_run: bool = False) -> int:
    daily_rows: dict[str, tuple[str, int, int, int, int]] = {}
    if paths.daily_csv.exists():
        with paths.daily_csv.open("r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                d = row["date"]
                daily_rows[d] = (
                    "",
                    int(row["requests"]),
                    int(row["pageviews"]),
                    int(row["bytes"]),
                    int(row["uniques"]),
                )

    break_rows: dict[tuple[str, str, str], int] = {}
    if paths.break_csv.exists():
        with paths.break_csv.open("r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                key = (row["captured"], row["dimension"], row["value"])
                break_rows[key] = int(row["count"])

    specs = (
        ("by_verified_bot", "verified_bot", "verifiedBotCategory"),
        ("by_user_agent", "user_agent", "userAgent"),
        ("by_country", "country", "clientCountryName"),
        ("by_path", "path", "clientRequestPath"),
    )

    window = cast("dict[str, object]", snap.get("window") or {})
    until = str(window.get("until", ""))
    capture_date = until.split("T")[0]

    queries = cast("list[dict[str, object]]", snap.get("queries") or [])
    for q in queries:
        qname = str(q.get("name", ""))
        data = cast("dict[str, object]", q.get("data") or {})
        viewer = cast("dict[str, object]", data.get("viewer") or {})
        zones = cast("list[dict[str, object]]", viewer.get("zones") or [])
        if not zones:
            continue
        z0 = zones[0]

        if qname == "daily_totals":
            groups_1d = cast("list[dict[str, object]]", z0.get("httpRequests1dGroups") or [])
            for item in groups_1d:
                dims = cast("dict[str, object]", item["dimensions"])
                d = str(dims["date"])
                # Skip the incomplete capture day so partial day counts never overwrite full days
                if capture_date and d >= capture_date:
                    continue
                prev = daily_rows.get(d)
                if prev is None or until >= prev[0]:
                    s_map = cast("dict[str, int]", item["sum"])
                    u_map = cast("dict[str, int]", item["uniq"])
                    daily_rows[d] = (
                        until,
                        int(s_map["requests"]),
                        int(s_map["pageViews"]),
                        int(s_map["bytes"]),
                        int(u_map["uniques"]),
                    )

        for sq, dim_name, dim_key in specs:
            if qname == sq:
                groups_adapt = cast(
                    "list[dict[str, object]]",
                    z0.get("httpRequestsAdaptiveGroups") or [],
                )
                for item in groups_adapt:
                    dims = cast("dict[str, object]", item.get("dimensions") or {})
                    val = dims.get(dim_key) or "(unverified)"
                    key = (until, dim_name, str(val))
                    cnt = int(cast("int", item.get("count", 0)))
                    if key not in break_rows or cnt > break_rows[key]:
                        break_rows[key] = cnt

    rel_daily = _display_path(paths.daily_csv, paths.root)
    rel_break = _display_path(paths.break_csv, paths.root)
    if dry_run:
        print(f"  [DRY-RUN] Would write {rel_daily} ({len(daily_rows)} rows)")
        print(f"  [DRY-RUN] Would write {rel_break} ({len(break_rows)} rows)")
        return 0

    paths.metrics_dir.mkdir(parents=True, exist_ok=True)
    with paths.daily_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
        w.writerow(["date", "requests", "pageviews", "bytes", "uniques"])
        for d in sorted(daily_rows.keys()):
            _, r, p, b, u = daily_rows[d]
            w.writerow([d, r, p, b, u])

    with paths.break_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
        w.writerow(["captured", "dimension", "value", "count"])
        for captured, dim, val in sorted(break_rows.keys()):
            w.writerow([captured, dim, val, break_rows[(captured, dim, val)]])

    print(f"wrote {rel_daily} ({len(daily_rows)} rows)")
    print(f"wrote {rel_break} ({len(break_rows)} rows)")
    return 0


def _capture_snapshot(paths: EdgePaths, *, days: int, dry_run: bool) -> int:
    env = _require_env("CF_RO_TOKEN", "CF_ZONE_ID", "CF_ACCOUNT_ID")
    token = env["CF_RO_TOKEN"]
    zone_id = env["CF_ZONE_ID"]
    account_id = env["CF_ACCOUNT_ID"]

    now = dt.datetime.now(dt.UTC)
    since = now - dt.timedelta(days=days)
    # Free-plan httpRequestsAdaptiveGroups queries are capped at a 24-hour window
    adaptive_since = now - dt.timedelta(days=1)

    since_iso = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    until_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    adaptive_iso = adaptive_since.strftime("%Y-%m-%dT%H:%M:%SZ")

    prefix = "[DRY-RUN] " if dry_run else ""
    print(f"{prefix}Capturing Cloudflare GraphQL analytics ({days}d window)...")

    vars_adaptive: dict[str, object] = {
        "zone": zone_id,
        "since": adaptive_iso,
        "until": until_iso,
    }
    vars_daily: dict[str, object] = {
        "zone": zone_id,
        "since": since.strftime("%Y-%m-%d"),
        "until": now.strftime("%Y-%m-%d"),
    }

    q_daily = (
        "query($zone:String!,$since:String!,$until:String!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequests1dGroups(limit:31,filter:{date_geq:$since,date_leq:$until},orderBy:[date_ASC]){"
        "dimensions{date} sum{requests pageViews bytes} uniq{uniques}}}}}"
    )
    q_bot = (
        "query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequestsAdaptiveGroups(limit:25,filter:{datetime_geq:$since,datetime_leq:$until},"
        "orderBy:[count_DESC]){count dimensions{verifiedBotCategory}}}}}"
    )
    q_agent = (
        "query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequestsAdaptiveGroups(limit:40,filter:{datetime_geq:$since,datetime_leq:$until},"
        "orderBy:[count_DESC]){count dimensions{userAgent}}}}}"
    )
    q_country = (
        "query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequestsAdaptiveGroups(limit:30,filter:{datetime_geq:$since,datetime_leq:$until},"
        "orderBy:[count_DESC]){count dimensions{clientCountryName}}}}}"
    )
    q_path = (
        "query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequestsAdaptiveGroups(limit:40,filter:{datetime_geq:$since,datetime_leq:$until},"
        "orderBy:[count_DESC]){count dimensions{clientRequestPath}}}}}"
    )
    q_beacon = (
        "query($zone:String!,$since:Time!,$until:Time!){viewer{zones(filter:{zoneTag:$zone}){"
        "httpRequestsAdaptiveGroups(limit:30,filter:{datetime_geq:$since,datetime_leq:$until,"
        'clientRequestPath:"/cdn-cgi/rum"},orderBy:[count_DESC]){'
        "count dimensions{clientCountryName userAgent}}}}}"
    )

    queries: list[dict[str, object]] = [
        _gql_query("daily_totals", q_daily, vars_daily, token),
        _gql_query("by_verified_bot", q_bot, vars_adaptive, token),
        _gql_query("by_user_agent", q_agent, vars_adaptive, token),
        _gql_query("by_country", q_country, vars_adaptive, token),
        _gql_query("by_path", q_path, vars_adaptive, token),
        _gql_query("beacon_requests", q_beacon, vars_adaptive, token),
    ]

    site_tag = os.environ.get("CF_SITE_TAG", "")
    if site_tag:
        q_rum = (
            "query($acct:String!,$tag:String!,$since:Time!,$until:Time!){viewer{accounts(filter:{accountTag:$acct}){"
            "rumPageloadEventsAdaptiveGroups(limit:100,filter:{siteTag:$tag,datetime_geq:$since,datetime_leq:$until},"
            "orderBy:[count_DESC]){count dimensions{countryName userAgentBrowser}}}}}"
        )
        queries.append(
            _gql_query(
                "rum_pageloads",
                q_rum,
                {
                    "acct": account_id,
                    "tag": site_tag,
                    "since": since_iso,
                    "until": until_iso,
                },
                token,
            )
        )

    doc: dict[str, object] = {
        "window": {"since": since_iso, "until": until_iso, "days": days},
        "queries": queries,
    }
    return fold_history(paths, doc, dry_run=dry_run)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> urllib.request.Request | None:
        _ = (req, fp, code, msg, headers, newurl)
        return None


def _probe_url(url: str) -> tuple[int, dict[str, str]]:
    safe_url = _ensure_https(url)
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(
        safe_url, method="GET", headers={"User-Agent": BROWSER_UA}
    )
    try:
        with opener.open(req, timeout=15) as resp:  # nosemgrep
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, hdrs
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}


def run_apply(paths: EdgePaths, *, dry_run: bool = False) -> int:
    load_env(paths.root)
    env = _require_env("CF_RW_TOKEN", "CF_ZONE_ID", "CF_ACCOUNT_ID")
    cfg_label = _display_path(paths.cf_json, paths.root)
    if dry_run:
        print(
            f"[DRY-RUN] Testing CF_RW_TOKEN authentication and previewing "
            f"changes against {cfg_label}..."
        )
    else:
        print(f"Reconciling live Cloudflare settings to {cfg_label}...")
    return check_drift(
        paths,
        token=env["CF_RW_TOKEN"],
        zone_id=env["CF_ZONE_ID"],
        account_id=env["CF_ACCOUNT_ID"],
        apply_changes=True,
        dry_run=dry_run,
    )


def run_audit(
    paths: EdgePaths,
    *,
    days: int = 30,
    drift_only: bool = False,
    snapshot_only: bool = False,
    dry_run: bool = False,
    site_url: str | None = None,
) -> int:
    load_env(paths.root)
    env = _require_env("CF_RO_TOKEN", "CF_ZONE_ID", "CF_ACCOUNT_ID")
    cfg_label = _display_path(paths.cf_json, paths.root)

    if drift_only:
        print(f"Comparing live Cloudflare zone and Access state against {cfg_label}...")
        return check_drift(
            paths,
            token=env["CF_RO_TOKEN"],
            zone_id=env["CF_ZONE_ID"],
            account_id=env["CF_ACCOUNT_ID"],
            apply_changes=False,
            dry_run=dry_run,
        )

    if snapshot_only:
        return _capture_snapshot(paths, days=days, dry_run=dry_run)

    failed = 0

    print("\n1. Capture & History")
    try:
        _capture_snapshot(paths, days=days, dry_run=dry_run)
        print(f"  PASS  snapshot processed ({days}d)")
    except (RuntimeError, urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"  FAIL  snapshot/history failed: {exc}")
        failed = 1

    print("\n2. Configuration Drift")
    try:
        rc = check_drift(
            paths,
            token=env["CF_RO_TOKEN"],
            zone_id=env["CF_ZONE_ID"],
            account_id=env["CF_ACCOUNT_ID"],
            apply_changes=False,
            dry_run=dry_run,
        )
        if rc != 0:
            failed = 1
    except (RuntimeError, FileNotFoundError, urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"  FAIL  drift check failed: {exc}")
        failed = 1

    print("\n3. Live Edge Behaviour")
    desired = _load_desired_config(paths.cf_json)
    resolved_site, gated_hosts = _derive_probe_targets(desired, site_url)
    if resolved_site:
        # Missing 404.html causes Cloudflare Pages SPA fallback (HTTP 200), triggering crawler loops
        status_404, _ = _probe_url(f"{resolved_site}/totally/made/up/path/")
        if status_404 == 404:
            print("  PASS  unknown paths return 404")
        else:
            print(f"  FAIL  unknown paths return {status_404} — expected 404 (soft-404 regression)")
            failed = 1

        _, root_hdrs = _probe_url(resolved_site)
        if "link" in root_hdrs:
            print("  FAIL  Link: header present — Early Hints appears active again")
            failed = 1
        else:
            print("  PASS  no Link: header — Early Hints inactive at the edge")

        status_robots, _ = _probe_url(f"{resolved_site}/robots.txt")
        if status_robots == 200:
            print("  PASS  robots.txt reachable")
        else:
            print(f"  FAIL  robots.txt returned {status_robots}")
            failed = 1

    for host in gated_hosts:
        p_code, p_hdrs = _probe_url(host)
        loc = p_hdrs.get("location", "")
        if p_code == 302 and "cloudflareaccess.com" in loc:
            print(f"  PASS  {host} gated by Access (302 -> cloudflareaccess.com)")
        else:
            print(f"  FAIL  {host} returned {p_code} (location: {loc or 'none'})")
            failed = 1

    print("\n4. Traffic Summary")
    if paths.daily_csv.exists():
        months: dict[str, list[tuple[int, int]]] = {}
        with paths.daily_csv.open("r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                m = row["date"][:7]
                months.setdefault(m, []).append((int(row["requests"]), int(row["bytes"])))
        prev_avg: float | None = None
        for m in sorted(months.keys()):
            items = months[m]
            avg_r = sum(x[0] for x in items) / len(items)
            avg_gb = (sum(x[1] for x in items) / len(items)) / (1024**3)
            delta = ""
            if prev_avg:
                pct = ((avg_r - prev_avg) / prev_avg) * 100.0
                delta = f"  ({pct:+.1f}%/day)"
            print(
                f"  {m}  {avg_r:10.0f} requests/day  {avg_gb:5.2f} GB/day  "
                f"over {len(items):2d} days{delta}"
            )
            prev_avg = avg_r

    return failed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudflare-edge",
        description="Reconcile declarative Cloudflare zone/Access state and capture GraphQL analytics.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root directory (defaults to current working directory).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"Path to declarative cloudflare.json (default: {DEFAULT_CONFIG_REL}).",
    )
    parser.add_argument(
        "--metrics-dir",
        type=Path,
        default=None,
        help=f"Directory for traffic CSVs (default: {DEFAULT_METRICS_REL}).",
    )
    parser.add_argument(
        "--site-url",
        default=None,
        help="Apex HTTPS site URL for live edge probes (derived from cloudflare.json when omitted).",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run analytics snapshot, drift check, and live probes.")
    p_audit.add_argument("--days", type=int, default=30, help="GraphQL daily lookback window.")
    mode = p_audit.add_mutually_exclusive_group()
    mode.add_argument("--drift-only", action="store_true", help="Run configuration drift check only.")
    mode.add_argument("--snapshot-only", action="store_true", help="Capture traffic snapshot only.")
    p_audit.add_argument("--dry-run", action="store_true", help="Inspect without writing CSV files.")

    p_apply = sub.add_parser("apply", help="Reconcile live Cloudflare zone settings to cloudflare.json.")
    p_apply.add_argument("--dry-run", action="store_true", help="Preview changes without mutating zone.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    paths = EdgePaths.resolve(root=args.root, config_path=args.config, metrics_dir=args.metrics_dir)
    try:
        if args.command == "audit":
            return run_audit(
                paths,
                days=args.days,
                drift_only=args.drift_only,
                snapshot_only=args.snapshot_only,
                dry_run=args.dry_run,
                site_url=args.site_url,
            )
        if args.command == "apply":
            return run_apply(paths, dry_run=args.dry_run)
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
