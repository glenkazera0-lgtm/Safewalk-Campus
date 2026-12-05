"""API test for live location + SOS.  python3 tests_sos.py   (clears data files)"""
import app as A, time
for p in A.F.values(): open(p, "w").close()

import students as _S, os
if os.path.exists(_S.PATH): os.remove(_S.PATH)
_S.import_csv("admission_no,name,code\nDEMO/0001/2026,Amina Wanjiru,1111\nDEMO/0002/2026,Brian Otieno,2222\nDEMO/0003/2026,Cynthia Mwangi,3333\nDEMO/0004/2026,David Kamau,")
def student_client(n):
    c = A.app.test_client(); adm = f"DEMO/000{n}/2026"
    proof = {1: "1111", 2: "2222", 3: "3333", 4: "kamau"}[n]
    r = c.post("/api/auth/activate", json={"adm": adm, "proof": proof, "password": "pass1234"}); assert r.status_code == 200, r.get_json()
    return c
st, st2, sec = student_client(1), student_client(2), A.app.test_client()
J = lambda r: r.get_json()
sec.post("/security/login", data={"password": "security123"})
# 1 GPS fix -> campus coords + nearest landmark
r = J(st.post("/api/location", json={"lat": -1.0910, "lng": 37.0120, "acc": 12})); print("gps ->", r)
print("manual ->", J(st2.post("/api/location", json={"node": "lexis"}))["name"])
assert st.post("/api/location", json={"lat": 999, "lng": 0}).status_code == 400
live = J(sec.get("/api/security/live"))["points"]; print("security sees", [(p["pid"], p["name"], p["sos"]) for p in live])
assert "token" not in str(live) and len(live) == 2
assert A.app.test_client().get("/api/security/live").status_code == 401 and st.get("/api/security/live").status_code == 401        # students can't see locations
# 2 SOS
s = J(st.post("/api/sos", json={"lat": -1.0910, "lng": 37.0120, "note": "being followed", "callback": "0711111111"})); print("sos ->", s)
print("repeat ->", J(st.post("/api/sos", json={}))["repeat"])
q = J(sec.get("/api/security/sos"))["sos"]; print("security list:", [(x["name"], x["status"], x["note"], x["callback"], x["live"]) for x in q])
print("student status:", J(st.get("/api/sos/status"))["status"])
print("ack:", J(sec.post(f"/api/security/sos/{s['id']}/ack")))
print("student status after ack:", J(st.get("/api/sos/status"))["status"])
print("live flags sos:", [p["sos"] for p in J(sec.get("/api/security/live"))["points"]])
st.post("/api/sos/cancel"); print("after cancel active:", J(st.get("/api/sos/status"))["active"], "| security list:", J(sec.get("/api/security/sos"))["sos"])
# 3 SOS from a device with no location at all (still reaches security)
s3 = J(st2.post("/api/sos", json={})); print("no-fix sos:", s3["status"], "located:", s3.get("located"))
# a 2nd device with nothing
st3 = student_client(3); s4 = J(st3.post("/api/sos", json={"note": "help"})); print("unlocated:", s4["status"], [x["name"] for x in J(sec.get("/api/security/sos"))["sos"]])
print("resolve:", J(sec.post(f"/api/security/sos/{s4['id']}/false_alarm")))
st.post("/api/location/stop"); print("after stop:", len(J(sec.get("/api/security/live"))["points"]))
