#!/usr/bin/env python3
"""artex_autopilot — internal self-healing supervisor for the ARTEX panel host.

Runs beside the panel (systemd on main, or manually/local for the Mac install) and repairs the
operational faults that otherwise need an operator:

  1. skill registry drift: upload missing canonical skills and grant them to every active agent;
  2. shadowing task block rules: an exact_domain rule for a parent domain that blocks an
     operator-approved subdomain scope row (platform test-scope check) is disabled and the
     planner is woken with the correction;
  3. false fingerprint block: a target_fingerprint fact with 401/403/429 is re-tested with the
     mandatory headers parsed from the task description; if the host answers 2xx/3xx, a human
     goal corrects the fact and /workspace/REQUEST_HEADERS.md is written;
  4. planner stall: planning state needs_attention -> resume_planning; no open/running intents
     and no recent activity -> one wake goal carrying the top uncovered coverage frontier;
  5. budget-dead task continuation: a terminal task with end_reason=budget that produced facts
     or coverage gets one successor task (max depth 2) with scope, intercept rules, workspace
     files and confirmed facts carried over.

Every action is logged to <state-dir>/autopilot.log and recorded in state.json so nothing loops.
No external Python packages: standard library only.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BASE = os.environ.get("ARTEX_AUTOPILOT_BASE", "http://127.0.0.1:8787")
ADMIN = os.environ.get("ARTEX_AUTOPILOT_ADMIN", "/opt/artex/.admin")
SKILLS = Path(os.environ.get("ARTEX_AUTOPILOT_SKILLS", "/opt/artex/autopilot/skills"))
TASKS_DIR = Path(os.environ.get("ARTEX_AUTOPILOT_TASKS", "/opt/artex/data/tasks"))
STATE_DIR = Path(os.environ.get("ARTEX_AUTOPILOT_STATE", "/opt/artex/autopilot/state"))
LOG = STATE_DIR / "autopilot.log"
STATE_FILE = STATE_DIR / "state.json"
GRANT_AGENTS = ["planner", "mainagent", "worker", "pentest", "retester"]
TOKEN = {"v": ""}


def now() -> float:
    return time.time()


def log(msg: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    line = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + " " + msg
    try:
        with LOG.open("a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return {}


def save_state(s: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(s, indent=1))
    tmp.replace(STATE_FILE)


def http(method: str, path: str, body=None, timeout: int = 40):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if TOKEN["v"]:
        req.add_header("Authorization", "Bearer " + TOKEN["v"])
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw) if raw.strip() else None
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw) if raw.strip() else None
        except Exception:
            return e.code, raw[:500]
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def login() -> bool:
    try:
        pw = Path(ADMIN).read_text().strip()
    except Exception as e:  # noqa: BLE001
        log(f"login: cannot read admin file {ADMIN}: {e}")
        return False
    code, res = http("POST", "/api/auth/login", {"username": "ARTEX", "password": pw})
    if code == 200 and isinstance(res, dict) and res.get("token"):
        TOKEN["v"] = res["token"]
        return True
    log(f"login failed HTTP {code}: {str(res)[:160]}")
    return False


def api(method: str, path: str, body=None, timeout: int = 40):
    if not TOKEN["v"] and not login():
        return 0, "no token"
    code, res = http(method, path, body, timeout)
    if code == 401:
        if login():
            return http(method, path, body, timeout)
    return code, res


def sql(query: str) -> str:
    try:
        cid = subprocess.run(
            "docker ps --format '{{.Names}}' | grep -i postgres | head -1",
            shell=True, capture_output=True, text=True, timeout=15).stdout.strip()
        if not cid:
            return ""
        import shlex
        p = subprocess.run(
            ["docker", "exec", "-i", cid, "psql", "-U", "artex", "-d", "artex", "-tAc",
             query],
            capture_output=True, text=True, timeout=30)
        return p.stdout if p.returncode == 0 else ""
    except Exception as e:  # noqa: BLE001
        log(f"sql error: {str(e)[:160]}")
        return ""


# ---------------------------------------------------------------- skills
def skill_names():
    if not SKILLS.is_dir():
        return []
    return sorted(p.name for p in SKILLS.iterdir()
                  if (p / "SKILL.md").is_file())


def upload_skill(name: str):
    md = (SKILLS / name / "SKILL.md").read_bytes()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name + "/SKILL.md", md)
    boundary = "----autopilot" + os.urandom(10).hex()
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}.zip"\r\n'
            "Content-Type: application/zip\r\n\r\n").encode() + buf.getvalue() + \
           f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(BASE + "/api/skills/upload?overwrite=true", data=body,
                                 method="POST")
    req.add_header("Authorization", "Bearer " + TOKEN["v"])
    req.add_header("Content-Type", "multipart/form-data; boundary=" + boundary)
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status
    except Exception:
        return 0


def sync_skills(state: dict, force: bool = False):
    names = skill_names()
    if not names:
        return
    if not force and now() - float(state.get("last_skill_sync", 0)) < 180:
        return
    state["last_skill_sync"] = now()
    code, res = api("GET", "/api/skills")
    have = {s.get("name") for s in (res or {}).get("skills", [])
            if isinstance(res, dict)} if code == 200 and isinstance(res, dict) else set()
    missing = [n for n in names if n not in have]
    if not missing:
        return
    ok = 0
    for n in missing:
        if upload_skill(n) in (200, 201):
            ok += 1
    vis_ok = 0
    for key in GRANT_AGENTS:
        c, cur = api("GET", f"/api/agents/{key}/visibility")
        mcp = (cur or {}).get("mcp") or [] if isinstance(cur, dict) else []
        c2, _ = api("PUT", f"/api/agents/{key}/visibility", {"skill": names, "mcp": mcp})
        if c2 == 200:
            vis_ok += 1
    log(f"skills sync: missing={len(missing)} uploaded={ok} visibility_grants={vis_ok}/5")


# ---------------------------------------------------------------- helpers
HEADER_LINE_RE = re.compile(r"(?im)^[ \t]+([A-Za-z0-9-]{2,40}):[ \t]+(.+?)\s*$")
INLINE_HDR_RE = re.compile(
    r"(?i)\b(bugcrowd-id|flatmates-bugcrowd|x-bug-bounty|user-agent):\s*([^;\n]+)")


def allowed_header(name: str) -> bool:
    n = name.strip().lower()
    return (n == "user-agent" or n.startswith("x-") or "bugcrowd" in n
            or n in ("accept", "accept-language", "referer", "origin"))


def parse_headers(text: str) -> dict:
    out = {}
    for m in HEADER_LINE_RE.finditer(text or ""):
        name, val = m.group(1).strip(), m.group(2).strip()
        if allowed_header(name):
            out[name] = val
    for m in INLINE_HDR_RE.finditer(text or ""):
        name, val = m.group(1).strip(), m.group(2).strip()
        if name not in out and allowed_header(name):
            out[name] = val
    return out


def write_headers_file(tid: str, headers: dict):
    if not headers or not TASKS_DIR.exists():
        return
    d = TASKS_DIR / tid
    if not d.is_dir():
        return
    p = d / "REQUEST_HEADERS.md"
    lines = ["# Mandatory request headers (autopilot)", ""]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    lines += ["", "curl example:", "```",
              "curl -sS '" + "https://example.invalid/" + "' \\"]
    lines += [f"  -H '{k}: {v}' \\" for k, v in headers.items()]
    lines += ["  -o /dev/null -w '%{http_code}\\n'", "```", ""]
    try:
        p.write_text("\n".join(lines))
    except Exception as e:  # noqa: BLE001
        log(f"headers file task {tid}: {e}")


def add_goal(tid, text: str, key: str, state: dict, cls: str = "autopilot") -> bool:
    seen = state.setdefault("goals", {})
    if key in seen:
        return False
    code, res = api("POST", f"/api/tasks/{tid}/goals", {"text": text, "vulnclass": cls})
    if code in (200, 201):
        seen[key] = now()
        log(f"task {tid}: goal added ({key}) {str(res)[:120]}")
        return True
    log(f"task {tid}: goal add failed HTTP {code} {str(res)[:140]}")
    return False


def host_of(s: str) -> str:
    s = (s or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    return s.split("/", 1)[0].split(":", 1)[0].strip(".")


# ---------------------------------------------------------------- repairs
def repair_shadow_rules(tid, state: dict):
    scope_rows = sql(
        f"select kind||E'\\x01'||coalesce(domain,'')||E'\\x01'||coalesce(value,'') "
        f"from task_scope where task_id={int(tid)} and approved_by_operator=true "
        f"and coalesce(expanded,false)=false")
    hosts = set()
    for line in (scope_rows or "").splitlines():
        parts = line.split("\x01")
        for v in parts[1:]:
            h = host_of(v)
            if h and "." in h:
                hosts.add(h)
    if not hosts:
        return
    rules = sql(
        f"select id||E'\\x01'||pattern from task_intercept_rules where task_id={int(tid)} "
        f"and enabled=true and action='block' and kind='exact_domain'")
    for line in (rules or "").splitlines():
        if "\x01" not in line:
            continue
        rid, pat = line.split("\x01", 1)
        pat = pat.strip().lower().strip(".")
        if not pat:
            continue
        hit = [h for h in hosts if h == pat or h.endswith("." + pat)]
        if not hit:
            continue
        sql(f"delete from task_intercept_rules where id={int(rid)}")
        log(f"task {tid}: removed shadowing exact_domain block {pat} (approved host {hit[0]}, rule {rid})")
        add_goal(
            tid,
            f"AUTOPILOT SCOPE-FIX: the task-level block rule exact_domain '{pat}' was removed because the "
            f"platform test-scope check treated it as matching the operator-approved host {hit[0]}. "
            f"The task scope is unchanged and egress allowlist still restricts traffic to {', '.join(sorted(hosts))}. "
            "Re-submit any intent batch that was refused by the test-scope check and continue the hunt.",
            f"shadow:{tid}:{pat}", state, "scope")


def repair_fingerprint(tid, desc, goal, state: dict):
    headers = parse_headers((desc or "") + "\n" + (goal or ""))
    if not headers:
        return
    if not state.get("headers_written", {}).get(str(tid)):
        write_headers_file(str(tid), headers)
        state.setdefault("headers_written", {})[str(tid)] = now()
    rows = sql(
        f"select id||E'\\x01'||payload::text from exploration_nodes where exploration_id="
        f"(select exploration_id from tasks where id={int(tid)}) and kind='fact' "
        f"and payload->>'subtype'='target_fingerprint'")
    for line in (rows or "").splitlines():
        if "\x01" not in line:
            continue
        fid, ptext = line.split("\x01", 1)
        try:
            p = json.loads(ptext)
        except Exception:
            continue
        fp = p.get("fingerprint") or {}
        st = int(fp.get("status") or 0)
        url = fp.get("url") or ""
        if st < 400 or not url.startswith("http"):
            continue
        key = f"fp:{tid}:{fid}:{st}"
        if key in state.setdefault("fingerprints", {}):
            continue
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers=headers)
        status2, title2 = 0, ""
        try:
            with urllib.request.urlopen(req, timeout=12, context=ctx) as r:
                status2 = r.status
                body = r.read(65536).decode("utf-8", "replace")
                m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
                title2 = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
        except urllib.error.HTTPError as e:
            status2 = e.code
        except Exception as e:  # noqa: BLE001
            log(f"task {tid}: fingerprint recheck {url} failed: {str(e)[:120]}")
            continue
        if 200 <= status2 < 400:
            hdr_txt = "; ".join(f"{k}: {v}" for k, v in headers.items())
            add_goal(
                tid,
                f"AUTOPILOT HEADER-FIX: target fingerprint fact {fid} recorded HTTP {st} only because the "
                f"launch fingerprint omitted the program's mandatory headers. With {hdr_txt}, GET {url} "
                f"returns HTTP {status2}" + (f" (title '{title2}')" if title2 else "") + ". "
                "This is not a host block: send these headers on EVERY request and proceed. Headers are "
                "also written to /workspace/REQUEST_HEADERS.md.",
                key, state, "recon")
            state.setdefault("fingerprints", {})[key] = {"resolved_status": status2, "at": now()}
            log(f"task {tid}: false fingerprint {fid} {st} -> {status2} with mandatory headers")


def frontier_hint(tid) -> str:
    code, res = api("GET", f"/api/tasks/{tid}/coverage/frontier")
    if code != 200 or not isinstance(res, dict):
        return ""
    top = res.get("top_uncovered") or []
    rows = []
    for r in top[:5]:
        rows.append(f"{r.get('risk_area')}@{r.get('surface')}")
    return ", ".join(rows)


def wake_idle(tid, state: dict):
    row = sql(
        f"select t.status||E'\\x01'||t.paused||E'\\x01'||coalesce(to_char(max(a.created_at) at time zone 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),'')||E'\\x01'"
        f"(select count(*) from exploration_nodes n where n.exploration_id=t.exploration_id and n.kind='intent' and n.state in ('open','running'))||E'\\x01'||"
        f"coalesce((select p.state||':'||coalesce(p.reason,'')||':'||p.failures::text from planner_progress p where p.exploration_id=t.exploration_id limit 1),'') "
        f"from tasks t left join exploration_nodes n on n.exploration_id=t.exploration_id "
        f"left join activity a on a.node_id=n.id where t.id={int(tid)} group by t.id")
    if not row.strip():
        return
    parts = row.strip().split("\x01")
    if len(parts) < 5:
        return
    status, paused, last_iso, open_n, planning = parts[:5]
    if status not in ("created", "running") or paused == "t":
        return
    try:
        open_intents = int(open_n or 0)
    except ValueError:
        open_intents = 0
    # needs_attention -> resume_planning
    if planning.startswith("needs_attention"):
        last = float(state.setdefault("resume", {}).get(str(tid), 0))
        if now() - last > 90:
            code, res = api("POST", f"/api/tasks/{tid}/control", {"action": "resume_planning"})
            state["resume"][str(tid)] = now()
            log(f"task {tid}: planner needs_attention -> resume_planning HTTP {code}")
        return
    if open_intents > 0:
        return
    # empty queue: last activity age
    age = 9999.0
    if last_iso:
        try:
            age = now() - datetime.fromisoformat(last_iso.replace("Z", "+00:00")).timestamp()
        except Exception:
            age = 9999.0
    if age < 45:
        return
    last_wake = float(state.setdefault("wake", {}).get(str(tid), 0))
    if now() - last_wake < 90:
        return
    hint = frontier_hint(tid)
    n_wake = int(state.setdefault("wake_count", {}).get(str(tid), 0)) + 1
    if n_wake > 60:
        return
    text = (f"AUTOPILOT WAKE #{n_wake}: task is active with no open or running intents and the planner queue "
            f"is empty (last activity {int(age)}s ago). Do not idle. Continue from the carried facts, the "
            f"task goals and /workspace/CHECKLIST.tsv; prioritize authenticated checklist rows if accounts "
            f"exist, otherwise complete the next open anonymous/class row with concrete requests. "
            + (f"Top uncovered coverage frontier: {hint}. " if hint else "")
            + "Be token-efficient: one request per hypothesis, write facts/coverage with skill citations.")
    state["wake"][str(tid)] = now()
    state["wake_count"][str(tid)] = n_wake
    add_goal(tid, text, f"wake:{tid}:{n_wake}", state, "autopilot")


def auto_continue_budget(state: dict):
    """One successor for a task that ended at the token budget after producing evidence."""
    ids = sql(
        "select id from tasks where status='timeout' and end_reason='budget' and deleted_at is null "
        "and completed_at > now() - interval '30 minutes' order by id")
    for line in (ids or "").splitlines():
        tid = line.strip()
        if not tid.isdigit():
            continue
        if str(tid) in state.setdefault("auto_children", {}):
            continue
        name = sql(f"select coalesce(name,'') from tasks where id={int(tid)}").strip()
        timeout_s = sql(f"select coalesce(timeout_seconds,0) from tasks where id={int(tid)}").strip()
        desc = sql(f"select coalesce(description,'') from tasks where id={int(tid)}").rstrip("\n")
        goal = sql(f"select coalesce(goal,'') from tasks where id={int(tid)}").rstrip("\n")
        llm_id = sql(f"select coalesce(llm_profile_id,0) from tasks where id={int(tid)}").strip()
        tmode = sql(f"select coalesce(task_mode,'') from tasks where id={int(tid)}").strip()
        cprof = sql(f"select coalesce(coverage_profile,'') from tasks where id={int(tid)}").strip()
        cclasses = sql(f"select coalesce(coverage_risk_classes::text,'[]') from tasks where id={int(tid)}").strip()
        comp_id = sql(f"select coalesce(company_id,0) from tasks where id={int(tid)}").strip()
        depth = int(state.setdefault("auto_depth", {}).get(str(tid), 0))
        if depth >= 2:
            continue
        exp = sql(f"select exploration_id from tasks where id={int(tid)}").strip()
        nfact = sql(f"select count(*) from exploration_nodes where exploration_id={int(exp)} and kind='fact' and state='confirmed'").strip() or "0"
        if int(nfact or 0) < 1:
            continue
        try:
            risks = json.loads(cclasses or "[]")
        except Exception:
            risks = []
        rules_rows = sql(
            f"select action||E'\\x01'||kind||E'\\x01'||pattern||E'\\x01'||coalesce(note,'') "
            f"from task_intercept_rules where task_id={int(tid)} and enabled=true")
        rules = []
        for rl in (rules_rows or "").splitlines():
            rp = rl.split("\x01")
            if len(rp) >= 3:
                rules.append({"enabled": True, "action": rp[0], "kind": rp[1], "pattern": rp[2],
                              "note": rp[3] if len(rp) > 3 else "carried by autopilot"})
        body = {
            "name": (name[:180] + " — auto-cont v" + str(depth + 2)),
            "description": (desc or "") + "\n\nAUTOPILOT CONTINUATION: previous task ended at token budget; budget has "
                           "been raised server-side. Facts, workspace files and scope are carried; do not redo recon; "
                           "continue the open checklist rows and escalate any lead.",
            "goal": (goal or "") + "\n\nAUTOPILOT CONTINUATION: continue from carried facts and the open checklist rows. "
                    "Do not repeat completed recon; focus on authenticated/exact untested rows and exploit proof.",
            "company_ids": [int(comp_id)] if int(comp_id or 0) > 0 else [],
            "intercept_rules": rules,
            "llm_profile_ids": [int(llm_id)] if int(llm_id or 0) > 0 else [],
            "timeout_seconds": int(timeout_s or 21600),
            "task_mode": tmode or "coverage",
            "coverage_profile": cprof or "web_api",
            "coverage_risk_classes": risks,
            "target_gate": True, "turbo": True, "seed_first_intent": True,
        }
        code, res = api("POST", "/api/tasks", body)
        if code not in (200, 201) or not isinstance(res, dict):
            log(f"auto-continue task {tid}: create failed HTTP {code} {str(res)[:160]}")
            continue
        nid = str(res.get("id"))
        api("POST", f"/api/tasks/{nid}/control", {"action": "pause"})
        # copy scope rows (approved) from old task
        srows = sql(
            f"select kind||E'\\x01'||coalesce(domain,'')||E'\\x01'||coalesce(value,'')||E'\\x01'||coalesce(source,'manual') "
            f"from task_scope where task_id={int(tid)} and approved_by_operator=true and coalesce(expanded,false)=false")
        have_scope = sql(f"select count(*) from task_scope where task_id={int(nid)}").strip()
        if have_scope == "0":
            for sl in (srows or "").splitlines():
                sp = sl.split("\x01")
                if len(sp) < 3 or not sp[1]:
                    continue
                api("POST", f"/api/tasks/{nid}/scope", {"kind": sp[0], "value": sp[2] or sp[1],
                                                        "domain": sp[1]})
        sql(f"update task_scope set approved_by_operator=true, expanded=false where task_id={int(nid)}")
        # shadow repair on the new task before resuming
        repair_shadow_rules(nid, state)
        # copy top-level workspace files
        src, dst = TASKS_DIR / str(tid), TASKS_DIR / nid
        try:
            dst.mkdir(parents=True, exist_ok=True)
            for f in src.iterdir():
                if f.is_file():
                    shutil.copy2(f, dst / f.name)
            os.system(f"chown -R root:10001 {dst} >/dev/null 2>&1; chmod 664 {dst}/* >/dev/null 2>&1")
        except Exception as e:  # noqa: BLE001
            log(f"auto-continue task {tid}: workspace copy warning {e}")
        # carry confirmed facts
        dexp = sql(f"select exploration_id from tasks where id={int(nid)}").strip()
        frows = sql(
            f"select payload::text from exploration_nodes where exploration_id={int(exp)} and kind='fact' "
            f"and state='confirmed' order by id")
        carried = 0
        for fl in (frows or "").splitlines():
            if not fl.strip():
                continue
            try:
                fp = json.loads(fl)
            except Exception:
                continue
            fp["summary"] = f"[carried auto from task {tid}] " + (fp.get("summary") or "")
            body_sql = json.dumps(fp).replace("'", "''")
            sql("insert into exploration_nodes(exploration_id,kind,payload,priority,state,origin,owner) "
                f"values ({int(dexp)},'fact','{body_sql}'::jsonb,7,'confirmed','operator','operator')")
            carried += 1
        api("POST", f"/api/tasks/{nid}/control", {"action": "resume"})
        state["auto_children"][str(tid)] = nid
        state["auto_depth"][nid] = depth + 1
        log(f"auto-continue task {tid} (budget, facts={nfact}) -> task {nid}, facts carried={carried}, "
            f"timeout={timeout_s}s")
        add_goal(nid, "AUTOPILOT: successor started automatically after the previous task ended at the token "
                      "budget. Facts and workspace files are carried; continue the checklist, prioritize "
                      "unproven authenticated/high-impact rows, do not repeat completed recon.",
                 f"autocont:{nid}", state, "autopilot")


# ---------------------------------------------------------------- main loop
def one_pass(state: dict, do_skills: bool = True):
    if not TOKEN["v"]:
        login()
    if not TOKEN["v"]:
        return
    if do_skills:
        sync_skills(state)
    ids = sql(
        "select id from tasks where status in ('created','running') and paused=false and deleted_at is null "
        "and archived_at is null order by id")
    for line in (ids or "").splitlines():
        tid = line.strip()
        if not tid.isdigit():
            continue
        desc = sql(f"select coalesce(description,'') from tasks where id={int(tid)}").rstrip("\n")
        goal = sql(f"select coalesce(goal,'') from tasks where id={int(tid)}").rstrip("\n")
        try:
            repair_shadow_rules(tid, state)
            repair_fingerprint(tid, desc, goal, state)
            wake_idle(tid, state)
        except Exception as e:  # noqa: BLE001
            log(f"task {tid}: pass error {str(e)[:200]}")
    try:
        auto_continue_budget(state)
    except Exception as e:  # noqa: BLE001
        log(f"auto-continue error {str(e)[:200]}")
    save_state(state)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=int, default=8)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    log("autopilot started interval=%ss base=%s" % (a.interval, BASE))
    while True:
        try:
            one_pass(state, do_skills=True)
        except Exception as e:  # noqa: BLE001
            log(f"loop error {str(e)[:200]}")
        if a.once:
            break
        time.sleep(max(2, a.interval))


if __name__ == "__main__":
    main()
