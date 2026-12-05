"""SafeWalk Campus - Flask server. Run: python3 app.py   (offline, no external services)"""
import json, os, subprocess, threading, time, uuid, datetime, functools, csv, io
from flask import Flask, g, request, jsonify, session, render_template, redirect, url_for, make_response
from ai.common import DATA, CAMPUS, NODES, EDGES
from ai.triage import Triage, ORDER
from ai import hotspot
from ai.assistant import Assistant
from ai import geo
import hashlib
import groupaudit

BASE = os.path.dirname(os.path.abspath(__file__))
ROUTER, GROUPS = os.path.join(BASE, "cpp", "router"), os.path.join(BASE, "cpp", "groups")
F = {k: os.path.join(DATA, v) for k, v in dict(
    pub="reports_public.jsonl",       # PUBLIC: id, ts, location, text   (no identity)
    priv="reports_private.jsonl",     # RESTRICTED: id -> sender token   (security-head only)
    review="review.json",             # security review state per report
    alerts="alerts.tsv",              # official alerts read by the C++ router
    groups="group_requests.tsv",
    glog="group_log.jsonl",           # append-only: every join/leave (kept for security even after a student leaves)
    gchat="group_chat.jsonl",         # group chat messages (members + security can read)
    live="live_locations.json",       # opt-in live positions (token -> last fix); security-only view
    swflags="switch_flags.json",      # security review state of students flagged for switching groups
    sos="sos.jsonl").items()}          # SOS events, newest state wins by id
WINDOW_MIN = 10       # group time window (minutes)
GRACE_MIN = 30        # a group stays visible (and its chat open) this long after its window ends, so the walk is covered
SWITCH_LIMIT = int(os.environ.get("SAFEWALK_SWITCH_LIMIT", "4"))   # group changes in 24 h that flag a student
SECURITY_PHONE = os.environ.get("SAFEWALK_SECURITY_PHONE", "0700 000 000")
LIVE_TTL = 300        # a live position older than 5 min is dropped from the security map
SECURITY_PASSWORD = os.environ.get("SAFEWALK_SECURITY_PASSWORD", "security123")

app = Flask(__name__)
import students
app.secret_key = students.secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=datetime.timedelta(days=7))
lock = threading.RLock()
triage, assistant = Triage(), Assistant()


# ---------- storage helpers ----------
def read_jsonl(p):
    if not os.path.exists(p): return []
    return [json.loads(l) for l in open(p) if l.strip()]

def append_jsonl(p, obj):
    with open(p, "a") as f: f.write(json.dumps(obj) + "\n")

def read_review():
    try: return json.load(open(F["review"]))
    except (OSError, ValueError): return {}

def write_review(r):
    json.dump(r, open(F["review"], "w"), indent=1)

def read_alerts(active_only=True):
    out, now = [], time.time()
    if os.path.exists(F["alerts"]):
        for l in open(F["alerts"]):
            p = l.rstrip("\n").split("\t")
            if len(p) < 5: continue
            a = {"id": p[0], "node": p[1], "severity": p[2], "expiry": int(p[3]), "reason": p[4],
                 "created": int(p[5]) if len(p) > 5 else 0, "source": p[6] if len(p) > 6 else "manual"}
            a["name"] = NODES[a["node"]]["name"]
            if not active_only or a["expiry"] >= now: out.append(a)
    return out

def add_alert(node, severity, reason, minutes, source):
    aid = "A" + uuid.uuid4().hex[:6]
    now = int(time.time())
    reason = reason.replace("\t", " ").replace("\n", " ")[:200]
    with lock, open(F["alerts"], "a") as f:
        f.write("\t".join([aid, node, severity, str(now + int(minutes) * 60), reason, str(now), source]) + "\n")
    return aid

def get_token():
    """Anonymous per-student ID (HMAC of the admission number). Set by the login check in before_request."""
    return g.tok

def with_token(resp):
    return make_response(resp)

def security_only(fn):
    @functools.wraps(fn)
    def w(*a, **k):
        if not session.get("security"):
            return jsonify(error="Security login required"), 401
        return fn(*a, **k)
    return w


# ---------- C++ engine wrappers ----------
def route(a, b, mode):
    out = subprocess.run([ROUTER, CAMPUS, F["alerts"], a, b, mode, str(int(time.time()))],
                         capture_output=True, text=True, timeout=5).stdout.strip().splitlines()
    if not out or out[0].startswith("ERROR"):
        return None
    d = {l.split()[0]: l.split()[1:] for l in out}
    ids = {x for al in d.get("ALERTS", []) for x in al.split(",")}
    return {"mode": mode, "path": d["PATH"], "dist": int(d["DIST"][0]), "minutes": int(d["MINUTES"][0]),
            "safety": int(d["SAFETY"][0]), "alerts": [al for al in read_alerts() if al["id"] in ids]}

def now_abs():
    """Minutes since the Unix epoch (what the C++ group engine works in; no midnight problems)."""
    return int(time.time() // 60)

def tod(abs_min):
    """Local minute-of-day of an absolute minute."""
    t = time.localtime(abs_min * 60); return t.tm_hour * 60 + t.tm_min

def tstr(abs_min):
    return fmt(tod(abs_min))

def groups(grace=0):
    """Groups from the C++ engine. grace>0 also lists windows that ended up to `grace` minutes ago."""
    if not os.path.exists(F["groups"]): open(F["groups"], "w").close()
    out = subprocess.run([GROUPS, F["groups"], str(WINDOW_MIN), str(now_abs()), str(grace)], capture_output=True, text=True).stdout
    res, now = [], now_abs()
    for l in out.splitlines():
        p = l.split("\t"); st, en = int(p[2]), int(p[3])
        res.append({"gid": f"{p[1]}|{st}", "dest": p[1], "dest_name": NODES[p[1]]["name"], "start_abs": st, "end_abs": en,
                    "start": tod(st), "end": tod(en), "start_hhmm": f"{tod(st) // 60:02d}:{tod(st) % 60:02d}",
                    "count": int(p[4]), "members": p[5].split(","),
                    "state": "upcoming" if now < st else "open" if now < en else "walking"})
    res.sort(key=lambda g: (g["start_abs"], g["dest"]))
    return res

def group_by_gid(gid, grace=GRACE_MIN):
    return next((g for g in groups(grace) if g["gid"] == gid), None)

def parse_departure(hhmm):
    """'21:05' -> absolute minute. Today; if that is more than 60 min in the past, assume tomorrow (e.g. 00:10 typed at 23:50)."""
    h, m = map(int, hhmm.split(":"))
    if not (0 <= h < 24 and 0 <= m < 60): raise ValueError
    n = datetime.datetime.now(); cand = n.replace(hour=h, minute=m, second=0, microsecond=0)
    if cand < n - datetime.timedelta(minutes=60): cand += datetime.timedelta(days=1)
    return int(cand.timestamp() // 60)


# ---------- access control ----------
OPEN_API = ("/api/auth/", "/api/security/", "/api/map")   # security routes have their own login check

@app.before_request
def gate():
    p = request.path
    if p.startswith("/api/") and not p.startswith(OPEN_API):
        adm = session.get("stu"); s = students.get(adm) if adm else None
        if not s or not s["enabled"] or not s["pw_hash"]:
            session.pop("stu", None)
            return jsonify(error="Please sign in with your admission number", login=True), 401
        g.tok, g.adm = s["token"], adm


# ---------- pages ----------
@app.route("/")
def student():
    s = students.get(session.get("stu") or "")
    if not s or not s["enabled"] or not s["pw_hash"]:
        session.pop("stu", None); return render_template("student_login.html")
    return render_template("student.html", nodes=list(NODES.values()), adm=session["stu"], name=s["name"])

@app.route("/security")
def security_page():
    if not session.get("security"):
        return render_template("login.html")
    return render_template("security.html", nodes=list(NODES.values()))

@app.post("/security/login")
def login():
    if request.form.get("password") == SECURITY_PASSWORD:
        session["security"] = True
        return redirect(url_for("security_page"))
    return render_template("login.html", error="Wrong password"), 401

@app.get("/security/logout")
def logout():
    session.clear(); return redirect(url_for("student"))


# ---------- student API ----------
@app.get("/api/map")
def api_map():
    return jsonify(nodes=list(NODES.values()), edges=EDGES)

@app.post("/api/route")
def api_route():
    d = request.json or {}
    a, b = d.get("from"), d.get("to")
    if a not in NODES or b not in NODES or a == b:
        return jsonify(error="Pick two different locations"), 400
    safest = route(a, b, "safest")      # SafeWalk offers the safest route only (the fastest option was removed on purpose)
    if not safest: return jsonify(error="No route found"), 404
    suggested = [g for g in groups() if g["dest"] == b]   # grace 0: only windows still open to join
    for g in suggested: g.pop("members")
    return jsonify(safest=safest, groups=suggested)

@app.get("/api/alerts")
def api_alerts():
    return jsonify(alerts=read_alerts())

def _public_group(g, t):
    return {**{k: v for k, v in g.items() if k != "members"}, "mine": t in g["members"]}

@app.get("/api/groups")
def api_groups():
    """Joinable windows for everyone; groups that have already set off only for their own members."""
    t = get_token()
    out = [_public_group(g, t) for g in groups(GRACE_MIN) if g["state"] != "walking" or t in g["members"]]
    return jsonify(groups=out, window=WINDOW_MIN)

@app.post("/api/group/join")
def api_join():
    d = request.json or {}
    dest, hhmm = d.get("dest"), d.get("time", "")
    if dest not in NODES: return jsonify(error="Unknown destination"), 400
    try: dep = parse_departure(hhmm)
    except Exception: return jsonify(error="Bad time"), 400
    if (dep // WINDOW_MIN) * WINDOW_MIN + WINDOW_MIN <= now_abs(): return jsonify(error="That time window has already passed"), 400
    t = get_token()
    with lock:
        # one active plan per student per destination: replace any earlier request for this destination
        rows = [l for l in open(F["groups"])] if os.path.exists(F["groups"]) else []
        rows = [l for l in rows if not (l.split("\t")[0] == t and l.split("\t")[1] == dest)]
        rows = [l for l in rows if len(l.split("\t")) < 3 or now_abs() - int(l.split("\t")[2]) < 2 * 1440]   # drop rows older than 2 days
        rows.append(f"{t}\t{dest}\t{dep}\n"); open(F["groups"], "w").writelines(rows)
        append_jsonl(F["glog"], {"ts": time.time(), "token": t, "dest": dest, "dep": dep, "action": "join"})
    g = next((x for x in groups(GRACE_MIN) if x["dest"] == dest and t in x["members"]), None)
    msg = (f"{g['count']} student(s) planned for {NODES[dest]['name']}, {fmt(g['start'])} to {fmt(g['end'])}." +
           (" You are the first. Others can join this window." if g["count"] == 1 else " You can chat with them below.")) if g else "Window already over"
    return jsonify(message=msg, group=_public_group(g, t) if g else None)

@app.post("/api/group/leave")
def api_leave():
    t = get_token(); dest = (request.json or {}).get("dest")
    with lock:
        rows = [l for l in open(F["groups"])] if os.path.exists(F["groups"]) else []
        rows = [l for l in rows if not (l.split("\t")[0] == t and l.split("\t")[1] == dest)]
        open(F["groups"], "w").writelines(rows)
        append_jsonl(F["glog"], {"ts": time.time(), "token": t, "dest": dest, "action": "leave"})
    return jsonify(ok=True)


# ---------- group chat (members only; security can read for safety) ----------
def first_names(g):
    """token -> display first name, with numbers added if two members share one."""
    names, seen, out = {}, {}, {}
    for tok in g["members"]:
        adm, st = students.by_token(tok); fn = (st["name"].split() or ["Student"])[0].title() if st else "Student"
        seen[fn] = seen.get(fn, 0) + 1; out[tok] = fn if seen[fn] == 1 else f"{fn} {seen[fn]}"
    return out

def chat_rows(gid):
    return [m for m in read_jsonl(F["gchat"]) if m["gid"] == gid]

@app.get("/api/group/chat")
def api_chat_get():
    gid = request.args.get("gid", ""); t = get_token()
    g = group_by_gid(gid)
    if not g or t not in g["members"]: return jsonify(error="You are not in this group"), 403
    names = first_names(g); after = float(request.args.get("after", 0) or 0)
    msgs = [{"id": m["ts"], "name": names.get(m["tok"], "Former member"), "mine": m["tok"] == t, "text": m["text"], "kind": m.get("kind", "msg")}
            for m in chat_rows(gid) if m["ts"] > after]
    return jsonify(messages=msgs, members=[names[x] + (" (you)" if x == t else "") for x in g["members"]],
                   group={k: v for k, v in g.items() if k != "members"})

@app.post("/api/group/chat")
def api_chat_post():
    d = request.json or {}; gid = d.get("gid", ""); t = get_token()
    text = " ".join((d.get("text") or "").split())[:300]
    g = group_by_gid(gid)
    if not g or t not in g["members"]: return jsonify(error="You are not in this group"), 403
    if not text: return jsonify(error="Write a message first"), 400
    with lock:
        recent = [m for m in chat_rows(gid) if m["tok"] == t and time.time() - m["ts"] < 60]
        if len(recent) >= 15: return jsonify(error="Slow down a little. Try again in a minute."), 429
        append_jsonl(F["gchat"], {"gid": gid, "ts": time.time(), "tok": t, "text": text})
    return jsonify(ok=True)


def fmt(mins):
    h, m = divmod(mins % 1440, 60); return f"{(h % 12) or 12}:{m:02d} {'AM' if h < 12 else 'PM'}"

@app.post("/api/report")
def api_report():
    d = request.json or {}
    text = (d.get("text") or "").strip()
    if len(text) < 3: return jsonify(error="Please write a short description"), 400
    text = text[:300]
    t = get_token()
    with lock:
        priv = read_jsonl(F["priv"])
        if sum(1 for r in priv if r["sender"] == t and time.time() - r["ts"] < 600) >= 5:
            return jsonify(error="Too many reports in a short time. Please wait a few minutes."), 429
        rid = "R" + uuid.uuid4().hex[:6]; ts = time.time()
        pred = triage.predict(text)
        loc = d.get("location") if d.get("location") in NODES else pred["location"]
        append_jsonl(F["pub"], {"id": rid, "ts": ts, "location": loc, "text": text})       # public, no identity
        append_jsonl(F["priv"], {"id": rid, "sender": t, "ts": ts})                         # restricted
        r = read_review(); r[rid] = {"status": "pending"}; write_review(r)
    return with_token(jsonify(id=rid, message="Warning posted as UNVERIFIED. Security will review it; it does not change route scores until confirmed."))

@app.get("/api/board")
def api_board():
    rev = read_review(); out = []
    for r in reversed(read_jsonl(F["pub"])[-60:]):
        st = rev.get(r["id"], {}).get("status", "pending")
        if st == "dismissed": continue
        out.append({**r, "name": NODES[r["location"]]["name"] if r["location"] else "Unspecified",
                    "status": "confirmed" if st == "confirmed" else "unverified"})
    return jsonify(reports=out)

def recent_warnings(hours=3):
    """Unverified-or-confirmed student warnings from the public board in the last few hours (content/location only)."""
    rev, now = read_review(), time.time()
    return [r for r in read_jsonl(F["pub"]) if now - r["ts"] <= hours * 3600 and rev.get(r["id"], {}).get("status", "pending") == "pending"]

@app.post("/api/chat")
def api_chat():
    d = request.json or {}
    q = (d.get("question") or "").strip()[:300]
    if not q: return jsonify(text="Ask me about routes, alerts or groups."), 400
    last = d.get("last") if isinstance(d.get("last"), dict) else {}
    ctx = {"route": route, "alerts": read_alerts, "groups": groups, "recent_warnings": recent_warnings,
           "default_from": d.get("from") if d.get("from") in NODES else None,
           "last": {k: v for k, v in last.items() if v in NODES}, "now_min": tod(now_abs()), "window": WINDOW_MIN, "phone": SECURITY_PHONE}
    return jsonify(assistant.answer(q, ctx))

# ---------- security API ----------
def build_queue():
    pub, rev = read_jsonl(F["pub"]), read_review()
    priv = {r["id"]: r["sender"] for r in read_jsonl(F["priv"])}
    items = []
    for r in pub:
        pr = triage.predict(r["text"])
        pr["location"] = r["location"] or pr["location"]
        items.append({**r, **pr, "status": rev.get(r["id"], {}).get("status", "pending"), "sender": priv.get(r["id"], "?")})
    pend = [i for i in items if i["status"] == "pending"]
    leader = triage.group_duplicates(pend)
    clusters = {}
    for i in pend: clusters.setdefault(leader[i["id"]], []).append(i)
    queue = []
    for lid, members in clusters.items():
        lead = next(m for m in members if m["id"] == lid)
        sev = min((m["severity"] for m in members), key=lambda s: ORDER[s])
        queue.append({"id": lid, "text": lead["text"], "ts": max(m["ts"] for m in members), "location": lead["location"],
                      "name": NODES[lead["location"]]["name"] if lead["location"] else "Unknown",
                      "severity": sev, "confidence": lead["confidence"], "low_quality": lead["low_quality"],
                      "quality_flags": lead["quality_flags"], "similar": len(members) - 1,
                      "member_ids": [m["id"] for m in members], "others": [m["text"] for m in members if m["id"] != lid]})
    queue.sort(key=lambda q: (ORDER[q["severity"]], q["low_quality"], -q["ts"]))
    return queue, items

@app.get("/api/security/queue")
@security_only
def api_queue():
    queue, items = build_queue()
    rev = read_review()
    hs = hotspot.detect([{"id": i["id"], "ts": i["ts"], "location": i["location"], "severity": i["severity"], "sender": i["sender"]}
                         for i in items if i["status"] != "dismissed"], now=time.time())
    dismissed = rev.get("_hotspots", {})
    active = {a["node"]: a["severity"] for a in read_alerts()}
    hs = [h for h in hs if time.time() - dismissed.get(h["location"], 0) > 3 * 3600 and h["location"] not in active]
    for h in hs:
        h["name"] = NODES[h["location"]]["name"]
        h["reports"] = [i["text"] for i in items if i["id"] in h["report_ids"]]   # content only, no identities
    return jsonify(queue=queue, hotspots=hs, alerts=read_alerts(), model={"trained_on": triage.n_train})

@app.post("/api/security/confirm")
@security_only
def api_confirm():
    d = request.json or {}
    queue, items = build_queue()
    q = next((x for x in queue if x["id"] == d.get("id")), None)
    if not q: return jsonify(error="Report not found"), 404
    sev = d.get("severity", q["severity"]); loc = d.get("location", q["location"])
    if sev not in ORDER or loc not in NODES: return jsonify(error="Need valid severity and location"), 400
    if sev != q["severity"]:
        triage.add_correction(q["text"], sev)                       # saved for retraining
    aid = add_alert(loc, sev, d.get("reason") or q["text"], d.get("duration", 180), "report:" + q["id"])
    with lock:
        r = read_review()
        for mid in q["member_ids"]: r[mid] = {"status": "confirmed", "alert": aid}
        write_review(r)
    return jsonify(ok=True, alert=aid)

@app.post("/api/security/dismiss")
@security_only
def api_dismiss():
    d = request.json or {}
    queue, _ = build_queue()
    q = next((x for x in queue if x["id"] == d.get("id")), None)
    if not q: return jsonify(error="Report not found"), 404
    if d.get("severity") in ORDER and d["severity"] != q["severity"]:
        triage.add_correction(q["text"], d["severity"])
    with lock:
        r = read_review()
        for mid in q["member_ids"]: r[mid] = {"status": "dismissed"}
        write_review(r)
    return jsonify(ok=True)

@app.post("/api/security/alert")
@security_only
def api_alert():
    d = request.json or {}
    if d.get("location") not in NODES or d.get("severity") not in ORDER: return jsonify(error="Invalid location/severity"), 400
    aid = add_alert(d["location"], d["severity"], d.get("reason", "Official alert"), d.get("duration", 180), "official")
    return jsonify(ok=True, alert=aid)

@app.post("/api/security/hotspot/accept")
@security_only
def api_hs_accept():
    d = request.json or {}
    loc = d.get("location")
    if loc not in NODES: return jsonify(error="Invalid location"), 400
    aid = add_alert(loc, d.get("severity", "medium"), d.get("reason", "Multiple student reports in a short time"), d.get("duration", 180), "hotspot")
    with lock:
        r = read_review()
        for rid in d.get("report_ids", []): r[rid] = {"status": "confirmed", "alert": aid}
        write_review(r)
    return jsonify(ok=True, alert=aid)

@app.post("/api/security/hotspot/dismiss")
@security_only
def api_hs_dismiss():
    loc = (request.json or {}).get("location")
    with lock:
        r = read_review(); r.setdefault("_hotspots", {})[loc] = time.time(); write_review(r)
    return jsonify(ok=True)

@app.delete("/api/security/alert/<aid>")
@security_only
def api_alert_del(aid):
    with lock:
        rows = [l for l in open(F["alerts"]) if l.split("\t")[0] != aid]
        open(F["alerts"], "w").writelines(rows)
    return jsonify(ok=True)

@app.get("/api/security/sender/<rid>")
@security_only
def api_sender(rid):
    """Accountability: the ONLY place a report is linked to its sender (restricted file)."""
    s = next((r for r in read_jsonl(F["priv"]) if r["id"] == rid), None)
    if not s: return jsonify(error="Not found"), 404
    adm, st = students.by_token(s["sender"])
    append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": "sender_lookup", "report": rid})
    return jsonify(report=rid, admission_no=adm, name=st["name"] if st else None, sender_token=s["sender"])

@app.get("/api/security/groups")
@security_only
def api_sec_groups():
    """All groups from the last 24 hours (counts only; names need the audited members call below)."""
    return jsonify(groups=[{k: v for k, v in g.items() if k != "members"} for g in reversed(groups(24 * 60))])

@app.get("/api/security/groups/members")
@security_only
def api_sec_group_members():
    """Who is in a group, who left it, and the group's chat. Every call is written to the audit log."""
    gid = request.args.get("gid", ""); g = group_by_gid(gid, 24 * 60)
    if not g: return jsonify(error="Group not found (kept 24 hours)"), 404
    adm_of = {}
    for tok in set(g["members"]) | {m["tok"] for m in chat_rows(gid)} | {e["token"] for e in read_jsonl(F["glog"]) if e["dest"] == g["dest"]}:
        a, st = students.by_token(tok); adm_of[tok] = {"adm": a, "name": st["name"]} if st else {"adm": None, "name": "Unknown"}
    log = [e for e in read_jsonl(F["glog"]) if e["dest"] == g["dest"] and e["action"] == "join" and (e["dep"] // WINDOW_MIN) * WINDOW_MIN == g["start_abs"]]
    left = [adm_of[e["token"]] for e in read_jsonl(F["glog"]) if e["dest"] == g["dest"] and e["action"] == "leave" and e["token"] not in g["members"]
            and any(j["token"] == e["token"] for j in log)]
    chat = [{"ts": m["ts"], "name": adm_of.get(m["tok"], {}).get("name", "?"), "adm": adm_of.get(m["tok"], {}).get("adm"), "text": m["text"]} for m in chat_rows(gid)]
    append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": "group_members_view", "gid": gid})
    return jsonify(group={k: v for k, v in g.items() if k != "members"}, members=[adm_of[t] for t in g["members"]], left=left, chat=chat)



# ---------- group switching flags + audit reports (security only) ----------
def audit(action, **kw):
    append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": action, **kw})

def who_of():
    """token -> {adm, name} for the roster (one pass, so reports do not scan the roster per row)."""
    m = {s["token"]: {"adm": adm, "name": s["name"]} for adm, s in students.load().items()}
    return m.get

def read_swflags():
    try: return json.load(open(F["swflags"]))
    except (OSError, ValueError): return {}

def place_names():
    return {k: v["name"] for k, v in NODES.items()}

_flag_view_audit = [0.0]

@app.get("/api/security/switchers")
@security_only
def api_switchers():
    """Students who changed or left groups at least SWITCH_LIMIT times in the last 24 hours."""
    _, changes = groupaudit.replay(read_jsonl(F["glog"]), WINDOW_MIN)
    flags = groupaudit.current_flags(changes, time.time(), SWITCH_LIMIT)
    recs, who, names = read_swflags(), who_of(), place_names()
    rows = []
    for tok, cs in flags.items():
        p = who(tok) or {"adm": None, "name": "Unknown"}; rec = recs.get(tok)
        rows.append({"adm": p["adm"], "name": p["name"], "count": len(cs), "state": groupaudit.flag_state(rec, len(cs)),
                     "note": (rec or {}).get("note", ""), "reviewed_ts": (rec or {}).get("ts"),
                     "timeline": [groupaudit.describe_change(c, WINDOW_MIN, names) for c in cs]})
    rows.sort(key=lambda r: (r["state"] != "new", -r["count"]))
    if rows and time.time() - _flag_view_audit[0] > 600:           # the portal refreshes often; log one view per 10 minutes
        _flag_view_audit[0] = time.time(); audit("switch_flags_view", flagged=len(rows))
    return jsonify(flagged=rows, limit=SWITCH_LIMIT, hours=groupaudit.LOOKBACK_H)

@app.post("/api/security/switchers/<path:adm>/<action>")
@security_only
def api_switcher_action(adm, action):
    if action not in ("review", "dismiss"): return jsonify(error="Invalid"), 400
    adm = students.norm(adm); tok = students.pseudonym(adm)
    _, changes = groupaudit.replay(read_jsonl(F["glog"]), WINDOW_MIN)
    cs = groupaudit.current_flags(changes, time.time(), SWITCH_LIMIT).get(tok)
    if not cs: return jsonify(error="This student is not flagged right now"), 404
    note = " ".join(str((request.json or {}).get("note", "")).split())[:300]
    with lock:
        recs = read_swflags(); recs[tok] = {"status": "reviewed" if action == "review" else "dismissed", "note": note, "ts": time.time(), "count": len(cs)}
        json.dump(recs, open(F["swflags"], "w"), indent=1)
    audit("switch_flag_" + action, adm=adm, count=len(cs), note=note)
    return jsonify(ok=True)

def report_args():
    """(report dict) for ?from=YYYY-MM-DD&to=YYYY-MM-DD&dest=&chat=1, or (None, error message)."""
    today = datetime.date.today()
    try:
        d1 = datetime.date.fromisoformat(request.args.get("from") or str(today - datetime.timedelta(days=6)))
        d2 = datetime.date.fromisoformat(request.args.get("to") or str(today))
    except ValueError: return None, "Dates must look like 2026-11-11"
    if d2 < d1: return None, "The end date is before the start date"
    if (d2 - d1).days > 92: return None, "Choose a range of 93 days or less"
    dest = request.args.get("dest") or None
    if dest and dest not in NODES: return None, "Unknown destination"
    chat = request.args.get("chat") == "1"
    start = datetime.datetime.combine(d1, datetime.time.min).timestamp()
    end = datetime.datetime.combine(d2 + datetime.timedelta(days=1), datetime.time.min).timestamp()
    rep = groupaudit.build_report(read_jsonl(F["glog"]), read_jsonl(F["gchat"]), sos_events().values(), who_of(), place_names(),
                                  WINDOW_MIN, start, end, SWITCH_LIMIT, include_chat=chat, dest=dest, grace=GRACE_MIN)
    audit("group_report", frm=rep["from"], to=rep["to"], dest=dest, chat=chat, fmt=request.args.get("format", "html"))
    return rep, None

@app.get("/api/security/report")
@security_only
def api_report_audit():
    rep, err = report_args()
    if err: return jsonify(error=err), 400
    if request.args.get("format") == "csv":
        buf = io.StringIO(); w = csv.writer(buf); w.writerow(groupaudit.CSV_COLUMNS); w.writerows(groupaudit.csv_rows(rep))
        r = make_response("\ufeff" + buf.getvalue())             # BOM so Excel reads names correctly
        r.headers["Content-Type"] = "text/csv; charset=utf-8"
        r.headers["Content-Disposition"] = f'attachment; filename="safewalk_group_audit_{rep["from"]}_to_{rep["to"]}.csv"'
        return r
    return jsonify(rep)

@app.get("/security/report")
def security_report_page():
    if not session.get("security"): return redirect(url_for("security_page"))
    rep, err = report_args()
    if err: return render_template("security_report.html", error=err, rep=None, now=time.strftime("%Y-%m-%d %H:%M")), 400
    return render_template("security_report.html", error=None, rep=rep, chat=request.args.get("chat") == "1", nodes=list(NODES.values()),
                           now=time.strftime("%Y-%m-%d %H:%M"), window=WINDOW_MIN, args=request.args)



# ---------- live location + SOS ----------
def pid(tok):
    """Short pseudonym shown to security instead of the device token."""
    return hashlib.sha1(tok.encode()).hexdigest()[:5].upper()

def read_live():
    try: d = json.load(open(F["live"]))
    except (OSError, ValueError): d = {}
    now = time.time()
    return {t: v for t, v in d.items() if now - v["ts"] <= LIVE_TTL}

def write_live(d):
    json.dump(d, open(F["live"], "w"))

def resolve_fix(d):
    """Accept {lat,lng} (GPS) or {node} (manual 'I am at ...'). Returns fix dict or None."""
    try:
        if d.get("lat") is not None and d.get("lng") is not None:
            lat, lng = float(d["lat"]), float(d["lng"])
            if not (-90 <= lat <= 90 and -180 <= lng <= 180): return None
            f = geo.from_gps(lat, lng); f.update(src="gps", lat=lat, lng=lng, acc=d.get("acc")); return f
    except (TypeError, ValueError): return None
    if d.get("node") in NODES:
        f = geo.from_node(d["node"]); f["src"] = "manual"; return f
    return None

def sos_events():
    """Latest state per SOS id (events are appended; later lines override earlier ones)."""
    out = {}
    for e in read_jsonl(F["sos"]): out.setdefault(e["id"], {}).update(e)
    return out

def sos_public(e):
    return {k: e.get(k) for k in ("id", "ts", "status", "node", "note", "x", "y", "acked_ts")}

@app.post("/api/location")
def api_location():
    """Student opts in to share; the app posts a fix every few seconds while the toggle is on."""
    fix = resolve_fix(request.json or {})
    if not fix: return jsonify(error="Need a valid location"), 400
    t = get_token()
    with lock:
        d = read_live(); d[t] = {**fix, "ts": time.time()}; write_live(d)
    return with_token(jsonify(ok=True, node=fix["node"], name=NODES[fix["node"]]["name"], x=fix["x"], y=fix["y"], off_campus=fix["off_campus"]))

@app.post("/api/location/stop")
def api_location_stop():
    t = get_token()
    with lock:
        d = read_live(); d.pop(t, None); write_live(d)
    return jsonify(ok=True)

@app.post("/api/sos")
def api_sos():
    d = request.json or {}
    t = get_token()
    fix = resolve_fix(d) or (read_live().get(t))
    with lock:
        mine = [e for e in sos_events().values() if e.get("sender") == t and e["status"] in ("active", "acknowledged")]
        if mine:                                    # already active: just refresh its location
            e = mine[0]
            if fix: append_jsonl(F["sos"], {"id": e["id"], **{k: fix.get(k) for k in ("x", "y", "node", "lat", "lng")}, "loc_ts": time.time()})
            return with_token(jsonify(id=e["id"], status=e["status"], phone=SECURITY_PHONE, repeat=True))
        recent = [e for e in sos_events().values() if e.get("sender") == t and time.time() - e["ts"] < 60]
        if recent: return jsonify(error="SOS was just sent. Hold on, security has it."), 429
        sid = "S" + uuid.uuid4().hex[:5].upper()
        ev = {"id": sid, "sender": t, "ts": time.time(), "status": "active", "note": (d.get("note") or "")[:200],
              "callback": (d.get("callback") or "")[:30], "node": fix["node"] if fix else None,
              "x": fix["x"] if fix else None, "y": fix["y"] if fix else None,
              "lat": fix.get("lat") if fix else None, "lng": fix.get("lng") if fix else None,
              "src": fix.get("src") if fix else "unknown"}
        append_jsonl(F["sos"], ev)
        if fix:                                      # pressing SOS implies sharing the live position with security
            live = read_live(); live[t] = {**fix, "ts": time.time()}; write_live(live)
    return with_token(jsonify(id=sid, status="active", phone=SECURITY_PHONE, located=bool(fix)))

@app.get("/api/sos/status")
def api_sos_status():
    t = get_token()
    mine = [e for e in sos_events().values() if e.get("sender") == t]
    mine.sort(key=lambda e: -e["ts"])
    e = mine[0] if mine else None
    if not e or e["status"] in ("cancelled",) or time.time() - e["ts"] > 6 * 3600:
        return jsonify(active=False, phone=SECURITY_PHONE)
    return jsonify(active=e["status"] in ("active", "acknowledged"), status=e["status"], id=e["id"], phone=SECURITY_PHONE)

@app.post("/api/sos/cancel")
def api_sos_cancel():
    t = get_token(); ids = [e["id"] for e in sos_events().values() if e.get("sender") == t and e["status"] in ("active", "acknowledged")]
    with lock:
        for i in ids: append_jsonl(F["sos"], {"id": i, "status": "cancelled", "closed_ts": time.time(), "closed_by": "student"})
    return jsonify(ok=True)

@app.get("/api/security/live")
@security_only
def api_sec_live():
    sos_by_tok = {e["sender"]: e["id"] for e in sos_events().values() if e["status"] in ("active", "acknowledged")}
    pts = [{"pid": pid(t), "x": v["x"], "y": v["y"], "node": v["node"], "name": NODES[v["node"]]["name"], "age": int(time.time() - v["ts"]),
            "src": v.get("src"), "off_campus": v.get("off_campus"), "sos": t in sos_by_tok} for t, v in read_live().items()]
    return jsonify(points=pts)

@app.get("/api/security/sos")
@security_only
def api_sec_sos():
    out = []
    for e in sos_events().values():
        if e["status"] not in ("active", "acknowledged"): continue
        live = read_live().get(e["sender"])
        x, y, node = (live["x"], live["y"], live["node"]) if live else (e.get("x"), e.get("y"), e.get("node"))
        out.append({"id": e["id"], "ts": e["ts"], "status": e["status"], "note": e.get("note", ""), "callback": e.get("callback", ""),
                    "x": x, "y": y, "node": node, "name": NODES[node]["name"] if node else "Unknown location",
                    "pid": pid(e["sender"]), "live": bool(live), "src": e.get("src"),
                    "student": (lambda a, st: {"adm": a, "name": st["name"]} if st else None)(*students.by_token(e["sender"]))})
    out.sort(key=lambda e: (e["status"] != "active", -e["ts"]))
    return jsonify(sos=out)

@app.post("/api/security/sos/<sid>/<action>")
@security_only
def api_sec_sos_action(sid, action):
    if action not in ("ack", "resolve", "false_alarm") or sid not in sos_events(): return jsonify(error="Invalid"), 400
    st = {"ack": "acknowledged", "resolve": "resolved", "false_alarm": "false_alarm"}[action]
    ev = {"id": sid, "status": st}
    ev["acked_ts" if action == "ack" else "closed_ts"] = time.time()
    with lock:
        append_jsonl(F["sos"], ev)
        append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": "sos_" + action, "sos": sid})
    return jsonify(ok=True)


# ---------- student accounts (admission-number roster) ----------
def _start_session(adm):
    session.clear(); session.permanent = True; session["stu"] = adm

@app.post("/api/auth/activate")
def api_activate():
    d = request.json or {}; adm = students.norm(d.get("adm")); key = ("act", adm, request.remote_addr)
    if students.throttled(key) or students.throttled(("ip", request.remote_addr), 20):
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    ok, err = students.activate(adm, d.get("proof"), d.get("password"))
    if err:
        students.fail(key); students.fail(("ip", request.remote_addr)); return jsonify(error=err), 400
    _start_session(ok); return jsonify(ok=True)

@app.post("/api/auth/login")
def api_login():
    d = request.json or {}; adm = students.norm(d.get("adm")); key = ("login", adm)
    if students.throttled(key) or students.throttled(("ip", request.remote_addr), 20):
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    ok, err = students.login(adm, d.get("password"))
    if err:
        students.fail(key); students.fail(("ip", request.remote_addr)); return jsonify(error=err), 401
    students.clear(key); _start_session(ok); return jsonify(ok=True)

@app.post("/api/auth/logout")
def api_logout():
    tok = students.get(session.get("stu") or "")
    if tok:
        with lock:
            d = read_live(); d.pop(tok["token"], None); write_live(d)       # stop sharing location on sign-out
    session.clear(); return jsonify(ok=True)

# ---------- roster management (Head of Security) ----------
@app.get("/api/security/roster")
@security_only
def api_roster():
    rows, stats, n = students.listing(request.args.get("q", ""))
    return jsonify(rows=rows, stats=stats, matches=n)

@app.post("/api/security/roster/import")
@security_only
def api_roster_import():
    text = (request.json or {}).get("csv", "")
    if len(text) > 2_000_000: return jsonify(error="File too large"), 400
    added, updated, errors = students.import_csv(text)
    append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": "roster_import", "added": added, "updated": updated})
    return jsonify(added=added, updated=updated, errors=errors[:20], error_count=len(errors))

@app.post("/api/security/roster/<path:adm>/<action>")
@security_only
def api_roster_action(adm, action):
    adm = students.norm(adm)
    if action == "reset": ok = students.set_flag(adm, pw_hash=None, activated_ts=None)
    elif action == "disable": ok = students.set_flag(adm, enabled=False)
    elif action == "enable": ok = students.set_flag(adm, enabled=True)
    elif action == "remove": ok = students.remove(adm)
    else: return jsonify(error="Invalid"), 400
    if not ok: return jsonify(error="Not found"), 404
    if action in ("disable", "remove", "reset"):            # kick them off the live map immediately
        with lock:
            d = read_live(); d.pop(students.pseudonym(adm), None); write_live(d)
    append_jsonl(os.path.join(DATA, "audit.jsonl"), {"ts": time.time(), "action": "roster_" + action, "adm": adm})
    return jsonify(ok=True)


if __name__ == "__main__":
    for p in F.values():
        if not os.path.exists(p): open(p, "w").close()
    if os.environ.get("SAFEWALK_DEMO") == "1" and not students.load():          # demo only: loads fake students
        students.import_csv(open(os.path.join(DATA, "students_sample.csv")).read()); print("Demo roster loaded (see data/students_sample.csv)")
    # host 0.0.0.0 -> reachable from phones over campus WiFi; still fully local/offline
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
