"""Group switching flags + audit reports.  python3 tests_audit.py"""
import app as A, groupaudit as G, os, time, json, csv, io, students as S
for p in A.F.values(): open(p, "w").close()
if os.path.exists(S.PATH): os.remove(S.PATH)
if os.path.exists(os.path.join(A.DATA, "audit.jsonl")): os.remove(os.path.join(A.DATA, "audit.jsonl"))
S.import_csv("admission_no,name,code\nDEMO/0001/2026,Amina Wanjiru,1\nDEMO/0002/2026,Brian Otieno,2\nDEMO/0003/2026,Cynthia Mwangi,3")
def cl(n):
    c = A.app.test_client(); assert c.post("/api/auth/activate", json={"adm": f"DEMO/000{n}/2026", "proof": str(n), "password": "pass1234"}).status_code == 200; return c
c1, c2, c3 = cl(1), cl(2), cl(3)
sec = A.app.test_client(); sec.post("/security/login", data={"password": "security123"})
J = lambda r: r.get_json(); bad = 0
def check(name, cond, extra=""):
    global bad
    print(("OK  " if cond else "FAIL"), name, extra if not cond else ""); bad += (not cond)

# ---- 1. pure logic on a hand-made log (window = 10 min, ts in seconds; dep in absolute minutes)
W = 10; base = 28_000_000                       # an absolute minute, far from "now"
def row(tok, dep_off, action, sec_off, dest="westGate"):
    r = {"ts": (base + sec_off // 60) * 60 + sec_off % 60, "token": tok, "dest": dest, "action": action}
    if action == "join": r["dep"] = base + dep_off
    return r
log = [row("a", 0, "join", 0), row("a", 0, "join", 30),            # same group twice: no change
       row("a", 10, "join", 60),                                    # moved to the next window: switch
       row("a", 20, "join", 120),                                   # switch
       row("a", 0, "leave", 180),                                   # leave
       row("b", 0, "join", 0), row("b", 0, "leave", 300),           # one leave only
       row("c", 0, "join", 0)]
en, ch = G.replay(log, W)
n = lambda t: sum(1 for c in ch if c["token"] == t)
check("same window twice is not a switch", n("a") == 3 and sum(1 for c in ch if c["token"] == "a" and c["kind"] == "switch") == 2, [c["kind"] for c in ch])
check("leave counts as a change", n("a") == 3 and n("b") == 1 and n("c") == 0, (n("a"), n("b"), n("c")))
check("outcomes", {(e["token"], e["outcome"]) for e in en} >= {("c", "stayed"), ("b", "left")})
fl = G.current_flags(ch, ch[-1]["ts"] + 10, 3)
check("flag at the limit only", set(fl) == {"a"}, set(fl))
check("old changes drop out after 24 h", G.current_flags(ch, ch[-1]["ts"] + 25 * 3600, 3) == {})
check("rolling_peak", G.rolling_peak([0, 10, 20, 90000]) == 3 and G.rolling_peak([]) == 0)
check("flag state: new, reviewed, back to new on more switching",
      G.flag_state(None, 3) == "new" and G.flag_state({"status": "reviewed", "count": 3}, 3) == "reviewed" and G.flag_state({"status": "reviewed", "count": 3}, 4) == "new")
# a finished walk is not a plan: joining a new window later is NOT a switch
log2 = [row("z", 0, "join", 0), row("z", 50, "join", 3600 * 2)]
check("joining after the first walk ended is not a switch", sum(1 for c in G.replay(log2, W)[1] if c["token"] == "z") == 0)

# ---- 2. through the app: a student who keeps changing groups
A.SWITCH_LIMIT = 4
ws = (A.now_abs() // 10) * 10
def at(off):
    x = time.localtime((ws + off) * 60); return f"{x.tm_hour:02d}:{x.tm_min:02d}"
check("no flags at first", J(sec.get("/api/security/switchers"))["flagged"] == [])
for off in (10, 20, 30): assert c1.post("/api/group/join", json={"dest": "westGate", "time": at(off)}).status_code == 200   # 2 switches
c1.post("/api/group/leave", json={"dest": "westGate"})                                                                     # 3
fl = J(sec.get("/api/security/switchers"))
check("3 changes: not flagged yet", fl["flagged"] == [], fl)
c1.post("/api/group/join", json={"dest": "westGate", "time": at(40)}); c1.post("/api/group/leave", json={"dest": "westGate"})   # 4
fl = J(sec.get("/api/security/switchers"))
check("4 changes: flagged", len(fl["flagged"]) == 1 and fl["flagged"][0]["adm"] == "DEMO/0001/2026" and fl["flagged"][0]["count"] == 4 and fl["flagged"][0]["state"] == "new", fl)
check("timeline readable", len(fl["flagged"][0]["timeline"]) == 4 and "moved" in fl["flagged"][0]["timeline"][0] and "left" in fl["flagged"][0]["timeline"][3], fl["flagged"][0]["timeline"])
# a student who joins once and stays is never flagged
c2.post("/api/group/join", json={"dest": "westGate", "time": at(10)}); c3.post("/api/group/join", json={"dest": "westGate", "time": at(10)})
check("steady students not flagged", [f["adm"] for f in J(sec.get("/api/security/switchers"))["flagged"]] == ["DEMO/0001/2026"])
# access control
check("students cannot see flags", c2.get("/api/security/switchers").status_code == 401)
check("anonymous cannot see flags", A.app.test_client().get("/api/security/switchers").status_code in (401, 302))
check("students cannot review flags", c2.post("/api/security/switchers/DEMO/0001/2026/review", json={}).status_code == 401)
# review + note; more switching brings it back
r = sec.post("/api/security/switchers/DEMO/0001/2026/review", json={"note": "  Spoke to student, wants a later group  "}); check("review ok", r.status_code == 200, J(r))
f = J(sec.get("/api/security/switchers"))["flagged"][0]; check("reviewed with note", f["state"] == "reviewed" and f["note"] == "Spoke to student, wants a later group", f)
c1.post("/api/group/join", json={"dest": "westGate", "time": at(50)}); c1.post("/api/group/leave", json={"dest": "westGate"})
f = J(sec.get("/api/security/switchers"))["flagged"][0]; check("more switching after review: needs review again", f["state"] == "new" and f["count"] == 5, f)
check("dismiss ok", sec.post("/api/security/switchers/DEMO/0001/2026/dismiss", json={}).status_code == 200)
check("unflagged student cannot be actioned", sec.post("/api/security/switchers/DEMO/0002/2026/review", json={}).status_code == 404)
check("bad action refused", sec.post("/api/security/switchers/DEMO/0001/2026/delete", json={}).status_code == 400)
check("student view never exposes flagging data", "switch" not in json.dumps(J(c1.get("/api/groups"))).lower())

# ---- 3. audit report
c2.post("/api/group/chat", json={"gid": next(g["gid"] for g in J(c2.get("/api/groups"))["groups"] if g["mine"]), "text": "Meet at the gate"})
q = f"from={time.strftime('%Y-%m-%d')}&to={time.strftime('%Y-%m-%d')}"
r = J(sec.get(f"/api/security/report?{q}"))
check("report has summary and groups", r["summary"]["groups"] >= 1 and r["summary"]["distinct_students"] == 3, r["summary"])
check("report lists flagged student", r["summary"]["flagged_students"] == 1 and r["flagged"][0]["adm"] == "DEMO/0001/2026", r["flagged"])
check("report counts messages", r["summary"]["messages"] == 1)
check("report has no chat text unless asked", all("chat" not in g for g in r["groups"]))
r2 = J(sec.get(f"/api/security/report?{q}&chat=1")); check("chat included on request", any(g.get("chat") and g["chat"][0]["text"] == "Meet at the gate" and g["chat"][0]["adm"] == "DEMO/0002/2026" for g in r2["groups"]))
check("destination filter", J(sec.get(f"/api/security/report?{q}&dest=mensHostel"))["summary"]["groups"] == 0)
resp = sec.get(f"/api/security/report?{q}&format=csv"); text = resp.get_data(as_text=True).lstrip("﻿")
rows = list(csv.reader(io.StringIO(text)))
check("csv download", resp.status_code == 200 and "attachment" in resp.headers["Content-Disposition"] and rows[0] == G.CSV_COLUMNS and len(rows) > 1, rows[:2])
check("csv flags the switcher", any(x[6] == "DEMO/0001/2026" and x[-1] == "yes" for x in rows[1:]))
page = sec.get(f"/security/report?{q}&chat=1"); html = page.get_data(as_text=True)
check("printable page renders", page.status_code == 200 and "Amina Wanjiru" in html and "Meet at the gate" in html and "flagged for switching" in html)
check("bad dates refused", sec.get("/api/security/report?from=2026-13-40").status_code == 400 and sec.get("/api/security/report?from=2026-11-10&to=2026-11-01").status_code == 400)
check("range over 93 days refused", sec.get("/api/security/report?from=2026-01-01&to=2026-11-01").status_code == 400)
check("unknown destination refused", sec.get(f"/api/security/report?{q}&dest=moon").status_code == 400)
check("students cannot get reports", c2.get(f"/api/security/report?{q}").status_code == 401 and c2.get("/security/report").status_code in (302, 401))
check("anonymous page redirects to security login", A.app.test_client().get("/security/report").status_code == 302)
audit = [json.loads(l) for l in open(os.path.join(A.DATA, "audit.jsonl"))]
acts = {a["action"] for a in audit}
check("everything is audited", {"switch_flags_view", "switch_flag_review", "switch_flag_dismiss", "group_report"} <= acts, acts)
check("empty period gives an empty, valid report", J(sec.get("/api/security/report?from=2020-01-01&to=2020-01-02"))["summary"]["groups"] == 0)
print("audit tests:", "ALL PASSED" if not bad else f"{bad} FAILED")
