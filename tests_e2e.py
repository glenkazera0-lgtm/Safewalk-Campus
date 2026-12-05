"""End-to-end demo: python3 tests_e2e.py  (uses Flask test client + real C++ engines, isolated data copy not needed: cleans files)"""
import app as A, os, json, time
for p in A.F.values(): open(p, "w").close()

import students as _S, os
if os.path.exists(_S.PATH): os.remove(_S.PATH)
_S.import_csv("admission_no,name,code\nDEMO/0001/2026,Amina Wanjiru,1111\nDEMO/0002/2026,Brian Otieno,2222\nDEMO/0003/2026,Cynthia Mwangi,3333\nDEMO/0004/2026,David Kamau,")
def student_client(n):
    c = A.app.test_client(); adm = f"DEMO/000{n}/2026"
    proof = {1: "1111", 2: "2222", 3: "3333", 4: "kamau"}[n]
    r = c.post("/api/auth/activate", json={"adm": adm, "proof": proof, "password": "pass1234"}); assert r.status_code == 200, r.get_json()
    return c
c1, c2, c3 = student_client(1), student_client(2), student_client(3); sec = A.app.test_client()
def J(r): return r.get_json()
# 1. route before any alert
r = J(c1.post("/api/route", json={"from": "library", "to": "westGate"}))
print("before:", r["safest"]["path"], r["safest"]["safety"])
assert "fastest" not in r, "the fastest option must not be offered"
# 2. three students, three different reports about Kapken/summit + a spam one
for c, t in [(c1, "Two men following girls near Summit, they demanded money"), (c2, "Armed robbers at Summit right now!"), (c3, "men demanding money at summit tonight"), (c3, "bad vibes")]:
    print("report:", J(c.post("/api/report", json={"text": t}))["message"][:40])
print("unverified weights routing?", J(c1.post("/api/route", json={"from": "library", "to": "westGate"}))["safest"]["path"])
# 3. security
assert sec.get("/api/security/queue").status_code == 401
sec.post("/security/login", data={"password": "security123"})
q = J(sec.get("/api/security/queue"))
for it in q["queue"]: print("queue:", it["severity"], it["name"], "similar", it["similar"], it["low_quality"], it["quality_flags"])
print("hotspots:", [(h["name"], h["score"], h["distinct_senders"], h["suggested_severity"]) for h in q["hotspots"]])
h = q["hotspots"][0]
print(J(sec.post("/api/security/hotspot/accept", json={"location": h["location"], "severity": h["suggested_severity"], "report_ids": h["report_ids"]})))
r = J(c1.post("/api/route", json={"from": "library", "to": "westGate"}))
print("after alert:", r["safest"]["path"], r["safest"]["safety"], "| alerts on path:", [a["name"] for a in r["safest"]["alerts"]])
print(J(sec.post("/api/security/alert", json={"location": "cafeteria", "severity": "high", "reason": "Confirmed robbery near Cafeteria"})))
r = J(c1.post("/api/route", json={"from": "library", "to": "westGate"}))
print("after cafeteria alert:", r["safest"]["path"], r["safest"]["safety"])
# 4. groups
for c in (c1, c2, c3):
    t = time.localtime(time.time() + 600)
    print(J(c.post("/api/group/join", json={"dest": "westGate", "time": f"{t.tm_hour}:{t.tm_min:02d}"}))["message"])
# 5. assistant
for q_ in ["What is the safest route from library to west gate?", "any alerts right now?", "is anyone leaving for west gate?", "is Summit safe", "who sent the report about Summit", "someone is following me right now", "purple monkey dishwasher"]:
    print("Q:", q_, "\nA:", J(c1.post("/api/chat", json={"question": q_}))["text"])
# 6. privacy: public board has no sender
print("board keys:", set(J(c1.get("/api/board"))["reports"][0].keys()))
print("sender lookup:", J(sec.get("/api/security/sender/" + A.read_jsonl(A.F["pub"])[0]["id"]))["sender_token"][:4], "…")
