"""Groups: 10-minute windows, member-only chat, security visibility.  python3 tests_groups.py"""
import app as A, os, time, students as S
for p in A.F.values(): open(p, "w").close()
if os.path.exists(S.PATH): os.remove(S.PATH)
S.import_csv("admission_no,name,code\nDEMO/0001/2026,Amina Wanjiru,1\nDEMO/0002/2026,Brian Otieno,2\nDEMO/0003/2026,Cynthia Mwangi,3\nDEMO/0004/2026,Amina Kamau,4")
def cl(n):
    c = A.app.test_client(); assert c.post("/api/auth/activate", json={"adm": f"DEMO/000{n}/2026", "proof": str(n), "password": "pass1234"}).status_code == 200; return c
c1, c2, c3, c4 = cl(1), cl(2), cl(3), cl(4)
sec = A.app.test_client(); sec.post("/security/login", data={"password": "security123"})
J = lambda r: r.get_json()
assert A.WINDOW_MIN == 10
ws = (A.now_abs() // 10) * 10                       # start of the current 10-minute window (absolute minutes)
t = time.localtime(ws * 60); hhmm = f"{t.tm_hour:02d}:{t.tm_min:02d}"
def at(off):                                         # a clock time `off` minutes into / after that window
    x = time.localtime((ws + off) * 60); return f"{x.tm_hour:02d}:{x.tm_min:02d}"
print("window", hhmm, "-", at(10))
print(J(c1.post("/api/group/join", json={"dest": "westGate", "time": at(0)}))["message"])
print(J(c2.post("/api/group/join", json={"dest": "westGate", "time": at(9)}))["message"])          # same window (9 min later)
print(J(c3.post("/api/group/join", json={"dest": "westGate", "time": at(10)}))["message"])         # NEXT window: separate group
g = [(x["gid"], x["count"], x["state"]) for x in J(c1.get("/api/groups"))["groups"]]; print("groups:", g)
assert sorted(x[1] for x in g) == [1, 2], g
gid = next(x["gid"] for x in J(c1.get("/api/groups"))["groups"] if x["count"] == 2)
# the old 30-minute behaviour must be gone: a student 20 minutes later is NOT in this window
assert J(c4.post("/api/group/join", json={"dest": "westGate", "time": at(20)}))["group"]["count"] == 1
# chat: members only
print("c1 posts:", c1.post("/api/group/chat", json={"gid": gid, "text": "I'm at the library gate"}).status_code)
print("c2 posts:", c2.post("/api/group/chat", json={"gid": gid, "text": "Coming, 2 mins"}).status_code)
print("outsider c3 read/post:", c3.get("/api/group/chat?gid=" + gid).status_code, c3.post("/api/group/chat", json={"gid": gid, "text": "hi"}).status_code)
print("anonymous read:", A.app.test_client().get("/api/group/chat?gid=" + gid).status_code)
r = J(c2.get("/api/group/chat?gid=" + gid)); print("c2 sees:", [(m["name"], m["text"], m["mine"]) for m in r["messages"]], r["members"])
assert len(r["messages"]) == 2 and not any("DEMO" in str(m) for m in r["messages"])
print("empty/spam:", c1.post("/api/group/chat", json={"gid": gid, "text": "  "}).status_code, [c1.post("/api/group/chat", json={"gid": gid, "text": "x"}).status_code for _ in range(15)][-1])
print("fake gid:", c1.post("/api/group/chat", json={"gid": "westGate|1", "text": "x"}).status_code)
# security
print("student on security API:", c1.get("/api/security/groups").status_code)
L = J(sec.get("/api/security/groups"))["groups"]; print("security list:", [(x["dest_name"], x["start_hhmm"], x["count"], x["state"]) for x in L])
m = J(sec.get(f"/api/security/groups/members?gid={gid}")); print("members:", [(x["adm"], x["name"]) for x in m["members"]], "| chat:", [(x["name"], x["text"]) for x in m["chat"]])
c2.post("/api/group/leave", json={"dest": "westGate"})
m = J(sec.get(f"/api/security/groups/members?gid={gid}")); print("after c2 leaves: members", [x["adm"] for x in m["members"]], "left", [x["adm"] for x in m["left"]])
print("audit entries:", sum(1 for l in open(os.path.join(A.DATA, "audit.jsonl")) if "group_members_view" in l))
# time that has passed
past = time.localtime((ws - 20) * 60); print("past window:", c1.post("/api/group/join", json={"dest": "westGate", "time": f"{past.tm_hour:02d}:{past.tm_min:02d}"}).status_code)
