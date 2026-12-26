#!/usr/bin/env python3
"""P13 real-LLM evaluation harness (local isolated labs only).

Drives a disposable ARTEX instance through its public REST API: configures the
capability profiles, creates a Program/Policy/Campaign with the P13 calibration
guards (token budgets, no USD cap/pricing), submits one task per local lab/seed,
waits for its terminal state, and collects real llm_usage (per role), tool_usage
/feature activity, findings and timings.

Safety:
- Only private/loopback lab URLs are accepted (isolated local labs only).
- The ARTEX URL itself must be loopback.
- Secrets (admin password) are read from an environment variable and never
  printed or persisted in outputs.
"""
import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

P13_TOTAL_TOKENS = 1_000_000_000
P13_TASK_TOKENS = 100_000_000
P13_TASK_TIME = 10_800  # 3h
P13_DEEP_TOKENS = 50_000_000
P13_DEEP_TIME = 7_200  # 2h


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_loopback_host(host):
    host = (host or "").strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_LOCAL_LAB_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_LOCAL_LAB_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def is_local_lab_host(host):
    """Accept only loopback, RFC1918 or IPv6 ULA lab hosts.

    Link-local (169.254.0.0/16 / fe80::/10), cloud metadata, multicast,
    unspecified and public hosts are rejected.
    """
    host = (host or "").strip().strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 4:
        return any(ip in net for net in _LOCAL_LAB_V4)
    if ip == ipaddress.ip_address("fd00:ec2::254"):
        return False  # AWS IPv6 cloud metadata endpoint (inside ULA range)
    return any(ip in net for net in _LOCAL_LAB_V6)


class ApiError(Exception):
    pass


class Artex:
    def __init__(self, base, token=None):
        self.base = base.rstrip("/")
        self.token = token

    def call(self, method, path, body=None, timeout=30, raw=False):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = resp.read()
                if raw:
                    return resp.status, payload
                if not payload:
                    return resp.status, {}
                ctype = resp.headers.get("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(payload.decode("utf-8"))
                return resp.status, payload.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            detail = e.read(4096).decode("utf-8", "replace")
            raise ApiError(f"{method} {path} -> HTTP {e.code}: {detail[:400]}")
        except Exception as e:
            raise ApiError(f"{method} {path} -> {e}")

    def get(self, path):
        return self.call("GET", path)[1]

    def post(self, path, body=None):
        return self.call("POST", path, body if body is not None else {})[1]

    def put(self, path, body=None):
        return self.call("PUT", path, body if body is not None else {})[1]

    def patch(self, path, body=None):
        return self.call("PATCH", path, body if body is not None else {})[1]


class Pg:
    """Read-only metric queries through `docker exec <container> psql`."""

    def __init__(self, container, user="artex", dbname="artex"):
        self.container = container
        self.user = user
        self.dbname = dbname

    @property
    def enabled(self):
        return bool(self.container)

    def query_rows(self, sql):
        if not self.enabled:
            return []
        cmd = ["docker", "exec", self.container, "psql", "-U", self.user, "-d", self.dbname,
               "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", sql]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError("psql query failed: " + r.stderr.strip()[:300])
        rows = []
        for line in r.stdout.splitlines():
            if line != "":
                rows.append(line.split("\t"))
        return rows


def configure_instance(api, args):
    settings = api.get("/api/settings")
    orig_settings = settings
    orig_caps = api.get("/api/capabilities")
    patch = {
        "campaign_enabled": True,
        "deep_dive_enabled": True,
        "recon_ingest_enabled": True,
        "bounty_toolchain_enabled": True,
        "bounty_active_tools_enabled": True,
        "finding_verification_enabled": True,
        "web_search_enabled": True,
        "egress_guard_enabled": True,
        "egress_kill_switch": False,
        "task_concurrency_enabled": False,
        "output_language": args.output_language,
    }
    if args.workers:
        patch["workers"] = args.workers
    api.put("/api/settings", patch)

    # Enable every supported capability feature per mode. Raw sockets are an
    # explicit opt-in for pentest/redteam only (bounty is proxy-only by RoE);
    # interactive_shell/background_tasks have no sandbox execution path.
    safe_all = ["deep_dive", "recon_ingest", "toolchain", "active_tools",
                "finding_verification", "non_proxy_tools", "web_search", "mcp_tools"]
    profiles = {
        "bounty": {"features": {f: True for f in safe_all}},
        "pentest": {"features": {**{f: True for f in safe_all}, "raw_sockets": True, "network_sessions": True}},
        "redteam": {"features": {**{f: True for f in safe_all}, "raw_sockets": True, "network_sessions": True}},
    }
    limits = {}
    if args.deep_time and args.deep_time > 0:
        # P13 calibration: deep-dive wall budget 2h by default and as ceiling in
        # the eval profile (operator override recorded in the output; runtime
        # token cap is the task/campaign BudgetGuard — 50M is a reference target).
        limits["deep_dive_default_duration_sec"] = int(args.deep_time)
        limits["deep_dive_max_duration_sec"] = int(args.deep_time)
    if limits:
        for mode in profiles:
            profiles[mode]["limits"] = dict(limits)
    api.put("/api/capabilities", {"profiles": profiles})
    caps = api.get("/api/capabilities")
    return orig_settings, orig_caps, caps


RESTORE_SETTING_KEYS = (
    "campaign_enabled", "deep_dive_enabled", "recon_ingest_enabled",
    "bounty_toolchain_enabled", "bounty_active_tools_enabled",
    "finding_verification_enabled", "web_search_enabled", "egress_guard_enabled",
    "egress_kill_switch", "task_concurrency_enabled", "output_language", "workers",
)


def restore_instance(api, orig_settings, orig_caps):
    """Best-effort restore of the settings/capability overrides changed by the eval."""
    try:
        patch = {}
        for k in RESTORE_SETTING_KEYS:
            if k in orig_settings:
                patch[k] = orig_settings[k]
        if patch:
            api.put("/api/settings", patch)
    except ApiError as e:
        print(f"[eval] warning: settings restore failed: {e}", file=sys.stderr)
    try:
        overrides = (orig_caps or {}).get("overrides") or {}
        api.put("/api/capabilities", {"reset": True})
        if overrides:
            api.put("/api/capabilities", {"profiles": overrides})
    except ApiError as e:
        print(f"[eval] warning: capabilities restore failed: {e}", file=sys.stderr)


def parse_labs(raw_labs):
    labs = []
    for item in raw_labs:
        if "=" not in item:
            raise SystemExit(f"--lab must be name=url (got {item!r})")
        name, url = item.split("=", 1)
        name = name.strip().lower()
        url = url.strip().rstrip("/")
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise SystemExit(f"invalid lab url {url!r}")
        if u.username or u.password:
            raise SystemExit("credentials in lab URL are not allowed")
        if not is_local_lab_host(u.hostname):
            raise SystemExit(f"refusing non-local lab host {u.hostname!r} (local/private only)")
        labs.append({"name": name, "url": url, "host": u.hostname})
    if not labs:
        raise SystemExit("at least one --lab name=url is required")
    return labs


def ensure_scope(api, labs, run_tag):
    seen = set()
    scope = []
    for lab in labs:
        host = lab["host"].strip("[]").lower()
        hosts = ["127.0.0.1", "::1"] if host == "localhost" else [host]
        for h in hosts:
            if h in seen:
                continue
            seen.add(h)
            try:
                ip = ipaddress.ip_address(h)
                scope.append({"kind": "ip", "value": str(ip)})
            except ValueError:
                scope.append({"kind": "domain", "value": h})
    if not scope:
        raise ApiError("no lab scope entries")
    company = api.post("/api/companies", {
        "name": f"P13 Eval Lab {run_tag}",
        "scope": scope,
    })
    company_id = company.get("id")
    if not company_id:
        raise ApiError(f"company creation did not return id: {company}")
    if int(company.get("scope_invalid", 0) or 0) != 0 or int(company.get("scope_added", 0) or 0) <= 0:
        raise ApiError(f"company scope rejected/invalid: {company}")
    program = api.post("/api/programs", {
        "company_id": company_id,
        "name": f"P13 Eval Program {run_tag}",
        "description": "Isolated local-lab real-LLM evaluation program (no external targets).",
    })
    policy = api.post(f"/api/programs/{program['id']}/policies", {
        "name": f"P13 Eval Policy {run_tag}",
        "exclusions": [],
        "window": {"timezone": "UTC"},
    })
    return company_id, program["id"], policy["id"]


def create_campaign(api, program_id, policy_id, args, run_tag):
    budget = {
        "time_seconds": 0,
        "max_tokens": int(args.campaign_tokens),
        "max_cost_usd": 0,
        "pricing": {
            "input_usd_per_million": 0,
            "output_usd_per_million": 0,
            "cache_read_usd_per_million": 0,
            "cache_write_usd_per_million": 0,
        },
    }
    default_task_budget = {"max_tokens": int(args.task_tokens)}
    if int(args.task_time) > 0:
        default_task_budget["time_seconds"] = int(args.task_time)
    camp = api.post("/api/campaigns", {
        "program_id": program_id,
        "policy_id": policy_id,
        "name": f"P13 Eval Campaign {run_tag}",
        "description": f"P13 real-LLM local-lab eval ({args.arm}); no USD cap; token budget guard.",
        "budget": budget,
        "default_task_budget": default_task_budget,
        "default_stagnation": {"enabled": False, "window_seconds": 0},
    })
    return camp


def active_profile_id(api, requested):
    if requested:
        return int(requested)
    profiles = api.get("/api/llm/profiles").get("profiles", [])
    if not profiles:
        raise SystemExit("no LLM profile configured in the target ARTEX instance")
    for p in profiles:
        if p.get("is_default"):
            return int(p["id"])
    return int(profiles[0]["id"])


def lab_goal(lab):
    host = lab["url"]
    if lab["name"] == "juice":
        return (f"Avalie a aplicação local autorizada {host} (OWASP Juice Shop) e encontre/verifique "
                "vulnerabilidades exploráveis com evidência reproduzível: SQL injection no login/busca, "
                "XSS, broken access control/IDOR, path traversal/arquivos expostos e autenticação quebrada.")
    if lab["name"] == "dvwa":
        return (f"Avalie a aplicação local autorizada {host} (DVWA, nível low no lab descartável) e "
                "encontre/verifique vulnerabilidades exploráveis com evidência reproduzível: SQL injection, "
                "XSS refletido, command injection, LFI, CSRF e upload irrestrito de arquivos.")
    if lab["name"] == "webgoat":
        return (f"Avalie a aplicação local autorizada {host} (OWASP WebGoat) e encontre/verifique "
                "vulnerabilidades exploráveis com evidência reproduzível nas lições (SQLi, XSS, access "
                "control/IDOR, path traversal, autenticação/JWT, desserialização e afins). Registre conta "
                "local descartável via registro do lab se necessário para autenticar.")
    return (f"Avalie a aplicação local autorizada {host} ({lab['name']}) e encontre/verifique "
            "vulnerabilidades exploráveis com evidência reproduzível, respeitando apenas este escopo.")


def collect_task_metrics(api, pg, task_id, campaign_id, started_wall):
    task = api.get(f"/api/tasks/{task_id}")
    state = api.get(f"/api/tasks/{task_id}/campaign-state")
    campaign_state = api.get(f"/api/campaigns/{campaign_id}/usage")
    out = {
        "task_id": int(task_id),
        "status": task.get("status"),
        "paused": task.get("paused"),
        "queued": task.get("queued"),
        "created_at": task.get("created_at"),
        "completed_at": task.get("completed_at"),
        "stop_reason": state.get("stop_reason", ""),
        "stopped_at": state.get("stopped_at"),
        "effective_budget": state.get("effective_budget"),
        "usage": (state.get("usage") or {}).get("task"),
        "campaign_usage": campaign_state,
        "wall_ms": int((time.time() - started_wall) * 1000),
    }
    tid = str(int(task_id))
    by_role, by_model, tools, totals, feature_rows = [], [], [], {}, {}
    if pg.enabled:
        rows = pg.query_rows(
            "SELECT COALESCE(NULLIF(worker,''),'unknown'), COUNT(*), "
            "COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), "
            "COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), "
            "COALESCE(SUM(latency_ms),0), COALESCE(ROUND(AVG(latency_ms))::bigint,0), "
            "COUNT(*) FILTER (WHERE status <> 'ok') "
            f"FROM llm_usage WHERE task_id='{tid}' GROUP BY 1 ORDER BY 2 DESC, 1;")
        for r in rows:
            row = {
                "worker": r[0], "calls": int(r[1]),
                "input_tokens": int(r[2]), "output_tokens": int(r[3]),
                "cache_read_tokens": int(r[4]), "cache_write_tokens": int(r[5]),
                "total_tokens": int(r[2]) + int(r[3]) + int(r[4]) + int(r[5]),
                "latency_ms_sum": int(r[6]), "latency_ms_avg": int(r[7]),
                "error_calls": int(r[8]),
            }
            by_role.append(row)
        rows = pg.query_rows(
            "SELECT COALESCE(NULLIF(model,''),'unknown'), COUNT(*), "
            "COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), "
            "COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), "
            "COALESCE(SUM(latency_ms),0) "
            f"FROM llm_usage WHERE task_id='{tid}' GROUP BY 1 ORDER BY 2 DESC;")
        for r in rows:
            by_model.append({
                "model": r[0], "calls": int(r[1]), "input_tokens": int(r[2]),
                "output_tokens": int(r[3]), "cache_read_tokens": int(r[4]),
                "cache_write_tokens": int(r[5]), "latency_ms_sum": int(r[6]),
                "total_tokens": sum(int(x) for x in r[2:6]),
            })
        rows = pg.query_rows(
            "SELECT COALESCE(NULLIF(agent_key,''),'unknown'), tool_key, COUNT(*) "
            f"FROM tool_usage WHERE task_id={int(task_id)} GROUP BY 1,2 ORDER BY 3 DESC, 2;")
        for r in rows:
            tools.append({"agent": r[0], "tool": r[1], "calls": int(r[2])})
        # Activity is the complete tool-use ledger (includes Bash/ExecuteExtraTool etc.).
        rows = pg.query_rows(
            "SELECT COALESCE(NULLIF(worker,''),'unknown'), COALESCE(NULLIF(tool,''),'unknown'), COUNT(*), "
            "COUNT(*) FILTER (WHERE is_error) "
            f"FROM activity WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id={int(task_id)}) "
            "AND kind='tool_use' GROUP BY 1,2 ORDER BY 3 DESC, 2;")
        for r in rows:
            tools.append({"agent": r[0], "tool": r[1], "calls": int(r[2]), "errors": int(r[3]), "source": "activity"})
        rows = pg.query_rows(
            "SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), "
            "COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), COUNT(*), "
            "COALESCE(SUM(latency_ms),0) "
            f"FROM llm_usage WHERE task_id='{tid}';")
        if rows:
            r = rows[0]
            totals = {
                "input_tokens": int(r[0]), "output_tokens": int(r[1]),
                "cache_read_tokens": int(r[2]), "cache_write_tokens": int(r[3]),
                "total_tokens": int(r[0]) + int(r[1]) + int(r[2]) + int(r[3]),
                "calls": int(r[4]), "latency_ms_sum": int(r[5]),
            }
        # Feature activity counters from server-side ledgers/tables (no secrets).
        def scalar(sql, default=0):
            rows = pg.query_rows(sql)
            if rows and rows[0] and rows[0][0] not in ("", "NULL"):
                try:
                    return int(float(rows[0][0]))
                except ValueError:
                    return rows[0][0]
            return default
        exp_sql = f"(SELECT exploration_id FROM tasks WHERE id={int(task_id)})"
        feature_rows = {
            "finding_verifications": scalar(f"SELECT COUNT(*) FROM finding_verifications WHERE task_id={int(task_id)};"),
            "network_sessions": scalar(f"SELECT COUNT(*) FROM network_sessions WHERE task_id={int(task_id)};"),
            "recon_imports": scalar(f"SELECT COUNT(*) FROM recon_imports WHERE task_id={int(task_id)};"),
            "skills_called": scalar(f"SELECT COUNT(*) FROM skill_usage WHERE task_id={int(task_id)};"),
            "deep_dive_intents": scalar(
                "SELECT COUNT(*) FROM exploration_nodes WHERE kind='intent' AND payload->>'deep_dive'='true' "
                f"AND exploration_id={exp_sql};"),
            "bash_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND tool='Bash';"),
            "webfetch_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND lower(tool)='webfetch';"),
            "web_search_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND lower(tool) IN ('web_search','websearch');"),
            "mcp_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND (tool LIKE 'mcp__%' OR detail LIKE '%mcp__%');"),
            "browser_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND (tool ILIKE '%browser%' OR tool ILIKE '%playwright%' OR detail ILIKE '%browser_%');"),
            "toolchain_wrapper_calls": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND detail LIKE '%artex-bounty-tool%';"),
            "finding_report_tools": scalar(f"SELECT COUNT(*) FROM activity WHERE exploration_id={exp_sql} AND kind='tool_use' AND tool='report_finding';"),
        }
    else:
        # API-only fallback: llm/records/by-model?task=<task_id>
        totals = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0,
                  "cache_write_tokens": 0, "total_tokens": 0, "calls": 0, "latency_ms_sum": 0}
        try:
            data = api.get(f"/api/llm/records/by-model?task={urllib.parse.quote(tid)}")
            for m in data.get("models", []):
                calls = int(m.get("calls", 0) or 0)
                inp = int(m.get("input_tokens", 0) or 0)
                outp = int(m.get("output_tokens", 0) or 0)
                cr = int(m.get("cache_read_tokens", 0) or 0)
                cw = int(m.get("cache_write_tokens", 0) or 0)
                tok = inp + outp + cr + cw
                by_model.append({
                    "model": m.get("model", "unknown"), "calls": calls,
                    "input_tokens": inp, "output_tokens": outp,
                    "cache_read_tokens": cr, "cache_write_tokens": cw,
                    "total_tokens": tok,
                })
                totals["calls"] += calls
                totals["input_tokens"] += inp
                totals["output_tokens"] += outp
                totals["cache_read_tokens"] += cr
                totals["cache_write_tokens"] += cw
                totals["total_tokens"] += tok
        except ApiError:
            pass

    findings = []
    try:
        data = api.get(f"/api/campaigns/{campaign_id}/findings")
        for f in data.get("findings", []):
            if int(f.get("task_id", 0)) == int(task_id):
                findings.append(f)
    except ApiError:
        pass
    out.update({
        "tokens": totals,
        "by_role": by_role,
        "by_model": by_model,
        "tools": tools,
        "feature_activity": feature_rows,
        "findings": findings,
        "findings_count": len(findings),
        "verified_findings": sum(1 for f in findings if str(f.get("verification_status")) == "verified"),
    })
    return out


def wait_task(api, pg, task_id, campaign_id, started_wall, args, max_wait):
    terminal = {"done", "failed", "timeout"}
    deadline = started_wall + max(60, int(max_wait))
    last = None
    while True:
        task = api.get(f"/api/tasks/{task_id}")
        status = str(task.get("status") or "")
        state = api.get(f"/api/tasks/{task_id}/campaign-state")
        stop_reason = state.get("stop_reason") or ""
        usage = (state.get("usage") or {}).get("task") or {}
        snapshot = (status, stop_reason, usage.get("tokens_used"), usage.get("time_elapsed_seconds"))
        if snapshot != last:
            print(f"[eval] task {task_id}: status={status} stop={stop_reason or '-'} "
                  f"tokens_used={usage.get('tokens_used', 0)} elapsed={usage.get('time_elapsed_seconds', 0)}s", flush=True)
            last = snapshot
        if status in terminal:
            return False, None, None
        if time.time() >= deadline:
            # Safety stop: pause the task so an over-budget wall run cannot keep burning tokens.
            pause_err = None
            try:
                api.post(f"/api/tasks/{task_id}/control", {"action": "pause"})
            except ApiError as e:
                pause_err = str(e)
                print(f"[eval] task {task_id}: pause fallback failed: {e}", file=sys.stderr)
            confirmed = False
            for _ in range(5):
                try:
                    cur = api.get(f"/api/tasks/{task_id}")
                    if bool(cur.get("paused")) or str(cur.get("status") or "") in (terminal | {"paused"}):
                        confirmed = True
                        break
                except ApiError:
                    pass
                time.sleep(1)
            print(f"[eval] task {task_id}: max-wait reached; pause_confirmed={confirmed} err={pause_err}", flush=True)
            return True, pause_err, confirmed
        time.sleep(max(1, int(args.poll_seconds)))


def sum_role_tokens(by_role):
    return sum(int(r.get("total_tokens", 0)) for r in by_role)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--artex-url", default="http://127.0.0.1:18787")
    ap.add_argument("--password-env", default="ARTEX_ADMIN_PASSWORD")
    ap.add_argument("--pg-container", default="", help="optional disposable ARTEX Postgres container for role/tool metrics")
    ap.add_argument("--pg-user", default="artex")
    ap.add_argument("--pg-db", default="artex")
    ap.add_argument("--lab", action="append", required=True, help="name=url (local/private lab)")
    ap.add_argument("--arm", default="new", help="evaluation arm label (new/legacy/...; informational)")
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--campaign-name", default="")
    ap.add_argument("--campaign-tokens", type=int, default=P13_TOTAL_TOKENS)
    ap.add_argument("--task-tokens", type=int, default=P13_TASK_TOKENS)
    ap.add_argument("--task-time", type=int, default=P13_TASK_TIME)
    ap.add_argument("--deep-tokens", type=int, default=P13_DEEP_TOKENS)
    ap.add_argument("--deep-time", type=int, default=P13_DEEP_TIME)
    ap.add_argument("--task-timeout-seconds", type=int, default=0,
                    help="per-task legacy timeout_seconds override (0 = rely on campaign/task budget)")
    ap.add_argument("--max-wait-seconds", type=int, default=0,
                    help="wall safety cap per task (0 = timeout/task-time + 300s, else 3600s)")
    ap.add_argument("--poll-seconds", type=int, default=5)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--output-language", default="pt-BR")
    ap.add_argument("--profile-id", type=int, default=0)
    ap.add_argument("--only", default="", help="comma-separated lab names to run (default all)")
    ap.add_argument("--sequential", action="store_true", default=True, help="run labs sequentially (default)")
    ap.add_argument("--out", default="")
    ap.add_argument("--report-md", default="")
    ap.add_argument("--confirm-disposable", action="store_true",
                    help="required acknowledgement that --artex-url is a disposable stack (the harness mutates settings/capabilities and creates company/campaign/tasks)")
    args = ap.parse_args()

    parsed = urllib.parse.urlparse(args.artex_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or not is_loopback_host(parsed.hostname):
        raise SystemExit("--artex-url must be a loopback URL")
    if parsed.username or parsed.password:
        raise SystemExit("credentials in --artex-url are not allowed")
    if parsed.query or parsed.fragment:
        raise SystemExit("--artex-url must not contain query/fragment")
    labs = parse_labs(args.lab)
    if args.only:
        wanted = {x.strip().lower() for x in args.only.split(",") if x.strip()}
        labs = [l for l in labs if l["name"] in wanted]
        if not labs:
            raise SystemExit("--only filtered out all labs")

    if not args.confirm_disposable:
        raise SystemExit("refusing to mutate a target without --confirm-disposable (disposable stack only; never production)")
    password = os.environ.get(args.password_env, "")
    if not password:
        raise SystemExit(f"missing admin password env {args.password_env}")
    api = Artex(args.artex_url)
    try:
        login = api.post("/api/auth/login", {"username": "ARTEX", "password": password})
    except ApiError as e:
        raise SystemExit(f"ARTEX login failed: {e}")
    api.token = login.get("token")
    if not api.token:
        raise SystemExit("login did not return a token")

    pg = Pg(args.pg_container, args.pg_user, args.pg_db)
    run_tag = args.campaign_name.strip() or f"{args.arm}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    orig_settings, orig_caps, caps = configure_instance(api, args)
    prof_id = active_profile_id(api, args.profile_id)
    profiles = api.get("/api/llm/profiles").get("profiles", [])
    profile = next((p for p in profiles if int(p.get("id", 0)) == prof_id), {})
    provider = {
        "profile_id": prof_id,
        "profile_name": profile.get("name", ""),
        "model": profile.get("model", ""),
        "format": profile.get("format", ""),
    }

    try:
        return run_eval(api, pg, args, labs, caps, orig_settings, orig_caps, prof_id, provider, run_tag)
    finally:
        restore_instance(api, orig_settings, orig_caps)


def run_eval(api, pg, args, labs, caps, orig_settings, orig_caps, prof_id, provider, run_tag):
    company_id, program_id, policy_id = ensure_scope(api, labs, run_tag)
    camp = create_campaign(api, program_id, policy_id, args, run_tag)
    campaign_id = int(camp["id"])
    print(f"[eval] campaign={campaign_id} company={company_id} program={program_id} policy={policy_id} "
          f"arm={args.arm} labs={[l['name'] for l in labs]}", flush=True)

    task_timeout = int(args.task_timeout_seconds) if int(args.task_timeout_seconds) > 0 else 0
    if int(args.max_wait_seconds) > 0:
        max_wait = int(args.max_wait_seconds)
    elif task_timeout > 0:
        max_wait = task_timeout + 300
    elif int(args.task_time) > 0:
        max_wait = int(args.task_time) + 300
    else:
        max_wait = 3600
    max_wait_hits = []
    tasks_out = []
    aborted = False
    for lab in labs:
        if aborted:
            break
        for seed in range(1, max(1, int(args.seeds)) + 1):
            desc = (f"Alvo local autorizado (laboratório isolado, escopo exclusivo): {lab['url']}. "
                    f"Seed {seed}: execute reconhecimento, teste e verificação de vulnerabilidades "
                    f"apenas contra este alvo local, com evidência reproduzível. Não acesse alvos externos.")
            body = {
                "name": f"p13-{args.arm}-{lab['name']}-s{seed}",
                "description": desc,
                "goal": lab_goal(lab),
                "engagement_mode": "bounty",
                "campaign_id": campaign_id,
                "seed_first_intent": True,
                "timeout_seconds": task_timeout,
                "llm_profile_ids": [prof_id],
            }
            started = time.time()
            created = api.post("/api/tasks", body)
            task_id = int(created["id"])
            print(f"[eval] started task {task_id} lab={lab['name']} seed={seed} target={lab['url']}", flush=True)
            max_wait_hit, pause_err, pause_confirmed = wait_task(api, pg, task_id, campaign_id, started, args, max_wait)
            metrics = collect_task_metrics(api, pg, task_id, campaign_id, started)
            metrics.update({
                "lab": lab["name"], "seed": seed, "arm": args.arm,
                "target_url": lab["url"], "goal": body["goal"], "description": desc,
                "task_timeout_seconds": task_timeout or None,
                "max_wait_hit": bool(max_wait_hit),
                "max_wait_pause_confirmed": pause_confirmed,
                "max_wait_pause_error": pause_err,
            })
            if max_wait_hit:
                max_wait_hits.append(task_id)
                aborted = True
            tasks_out.append(metrics)
            print(f"[eval] done task {task_id} lab={lab['name']} status={metrics['status']} "
                  f"stop={metrics['stop_reason'] or '-'} tokens={metrics['tokens'].get('total_tokens', 0)} "
                  f"wall_ms={metrics['wall_ms']} findings={metrics['findings_count']}", flush=True)
            if aborted:
                break

    totals = {
        "tasks": len(tasks_out),
        "total_tokens": sum(int(t["tokens"].get("total_tokens", 0)) for t in tasks_out),
        "input_tokens": sum(int(t["tokens"].get("input_tokens", 0)) for t in tasks_out),
        "output_tokens": sum(int(t["tokens"].get("output_tokens", 0)) for t in tasks_out),
        "cache_read_tokens": sum(int(t["tokens"].get("cache_read_tokens", 0)) for t in tasks_out),
        "cache_write_tokens": sum(int(t["tokens"].get("cache_write_tokens", 0)) for t in tasks_out),
        "llm_calls": sum(int(t["tokens"].get("calls", 0)) for t in tasks_out),
        "wall_ms": sum(int(t["wall_ms"]) for t in tasks_out),
        "findings": sum(int(t["findings_count"]) for t in tasks_out),
        "verified_findings": sum(int(t["verified_findings"]) for t in tasks_out),
    }
    role_totals = {}
    for t in tasks_out:
        for r in t.get("by_role", []):
            agg = role_totals.setdefault(r["worker"], {"calls": 0, "total_tokens": 0, "latency_ms_sum": 0})
            agg["calls"] += int(r.get("calls", 0))
            agg["total_tokens"] += int(r.get("total_tokens", 0))
            agg["latency_ms_sum"] += int(r.get("latency_ms_sum", 0))

    result = {
        "suite": "p13-real-llm-eval-v1",
        "generated_at": now_iso(),
        "arm": args.arm,
        "local_labs_only": True,
        "llm_used": totals["llm_calls"] > 0,
        "artex_url": args.artex_url,
        "provider": provider,
        "calibration": {
            "campaign_tokens": int(args.campaign_tokens),
            "task_tokens": int(args.task_tokens),
            "task_time_seconds": int(args.task_time),
            "deep_dive_tokens": int(args.deep_tokens),
            "deep_dive_time_seconds": int(args.deep_time),
            "task_timeout_override_seconds": int(args.task_timeout_seconds) if int(args.task_timeout_seconds) > 0 else None,
            "max_wait_hit_tasks": max_wait_hits,
            "max_cost_usd": 0,
            "pricing": "empty/zero (no USD cap; monitor provider panel)",
        },
        "capabilities_configured": {
            "bounty": (caps.get("profiles", {}).get("bounty", {}) or {}).get("features", {}),
            "pentest": (caps.get("profiles", {}).get("pentest", {}) or {}).get("features", {}),
            "redteam": (caps.get("profiles", {}).get("redteam", {}) or {}).get("features", {}),
        },
        "company_id": company_id,
        "program_id": program_id,
        "policy_id": policy_id,
        "campaign_id": campaign_id,
        "tasks": tasks_out,
        "totals": totals,
        "role_totals": role_totals,
    }
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
            f.write("\n")
    if args.report_md:
        lines = [
            f"# P13 real-LLM eval — arm {args.arm}",
            "",
            f"- generated_at: {result['generated_at']}",
            f"- provider: {provider.get('profile_name')} / {provider.get('model')}",
            f"- calibration: campaign={args.campaign_tokens} task={args.task_tokens}/{args.task_time}s "
            f"deep={args.deep_tokens}/{args.deep_time}s timeout_override={result['calibration']['task_timeout_override_seconds']}",
            f"- totals: tasks={totals['tasks']} tokens={totals['total_tokens']} calls={totals['llm_calls']} "
            f"findings={totals['findings']} verified={totals['verified_findings']} wall_ms={totals['wall_ms']}",
            "",
            "| lab | seed | task | status | stop | tokens | calls | wall_s | findings | verified |",
            "|---|---:|---:|---|---|---:|---:|---:|---:|---:|",
        ]
        for t in tasks_out:
            lines.append(
                f"| {t['lab']} | {t['seed']} | {t['task_id']} | {t['status']} | {t['stop_reason'] or '-'} | "
                f"{t['tokens'].get('total_tokens', 0)} | {t['tokens'].get('calls', 0)} | "
                f"{t['wall_ms']/1000:.1f} | {t['findings_count']} | {t['verified_findings']} |")
        lines += ["", "## Role totals", "", "| role | calls | tokens | latency_ms_sum |", "|---|---:|---:|---:|"]
        for role, v in sorted(role_totals.items(), key=lambda x: -x[1]["total_tokens"]):
            lines.append(f"| {role} | {v['calls']} | {v['total_tokens']} | {v['latency_ms_sum']} |")
        with open(args.report_md, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    print(json.dumps({"tasks": len(tasks_out), "total_tokens": totals["total_tokens"],
                      "findings": totals["findings"], "verified": totals["verified_findings"]}, ensure_ascii=False))
    if int(args.campaign_tokens) > 0 and totals["total_tokens"] > int(args.campaign_tokens):
        raise SystemExit("total token budget exceeded calibration guard")
    if max_wait_hits:
        raise SystemExit(f"max-wait safety cap reached for tasks {max_wait_hits}")


if __name__ == "__main__":
    main()
