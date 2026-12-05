"""Access-control tests: only roster students can use SafeWalk.  python3 tests_auth.py"""
import app as A, students as S, os
for p in A.F.values(): open(p, "w").close()
if os.path.exists(S.PATH): os.remove(S.PATH)
S.import_csv("admission_no,name,code\nSC211/1234/2024,Jane Wanjiku,4821\nSC211/5555/2024,Peter Njoroge,\nbad number,Nobody,")
J = lambda r: r.get_json()
anon = A.app.test_client()
print("anon page is login:", b"First time" in anon.get("/").data)
for url in ["/api/alerts", "/api/groups", "/api/board", "/api/sos/status"]:
    assert anon.get(url).status_code == 401, url
assert anon.post("/api/report", json={"text": "hello there"}).status_code == 401
assert anon.post("/api/sos", json={}).status_code == 401
assert anon.post("/api/chat", json={"question": "any alerts"}).status_code == 401
print("anonymous API calls blocked: ok")
# not on roster
r = anon.post("/api/auth/activate", json={"adm": "SC999/0000/2024", "proof": "x", "password": "secret1"}); print("not on roster ->", r.status_code, J(r)["error"])
# on roster but wrong proof (guessing someone else's number)
r = anon.post("/api/auth/activate", json={"adm": "SC211/1234/2024", "proof": "wrongcode", "password": "secret1"}); print("wrong code ->", r.status_code)
r = anon.post("/api/auth/activate", json={"adm": "sc211/1234/2024", "proof": "Jane", "password": "secret1"}); print("surname instead of code ->", r.status_code, "(code required for this student)")
# correct activation (lower case + spaces normalised)
jane = A.app.test_client()
r = jane.post("/api/auth/activate", json={"adm": " sc211/1234/2024 ", "proof": "4821", "password": "secret1"}); print("activate ->", r.status_code)
print("now logged in:", jane.get("/api/alerts").status_code)
r = A.app.test_client().post("/api/auth/activate", json={"adm": "SC211/1234/2024", "proof": "4821", "password": "hijack1"}); print("2nd activation ->", r.status_code, J(r)["error"])
peter = A.app.test_client(); print("surname activation (no code on roster) ->", peter.post("/api/auth/activate", json={"adm": "SC211/5555/2024", "proof": "njoroge", "password": "secret2"}).status_code)
# login / wrong password / lockout
c = A.app.test_client()
print("bad login ->", c.post("/api/auth/login", json={"adm": "SC211/1234/2024", "password": "nope"}).status_code)
print("good login ->", c.post("/api/auth/login", json={"adm": "SC211/1234/2024", "password": "secret1"}).status_code)
d = A.app.test_client(); codes = [d.post("/api/auth/login", json={"adm": "SC211/5555/2024", "password": "x"}).status_code for _ in range(6)]; print("lockout sequence:", codes)
# security manages roster
sec = A.app.test_client(); sec.post("/security/login", data={"password": "security123"})
print("student cannot use roster API:", jane.get("/api/security/roster").status_code)
print("roster:", J(sec.get("/api/security/roster"))["stats"])
print("import:", J(sec.post("/api/security/roster/import", json={"csv": "SC211/7777/2024,New Student,9999\nbad!!,x"})))
jane.post("/api/report", json={"text": "Men following girls near Kapken"})
rid = A.read_jsonl(A.F["pub"])[0]["id"]
print("public report has no identity:", "SC211" not in open(A.F["pub"]).read() and "SC211" not in open(A.F["priv"]).read())
print("trace sender (security only):", {k: v for k, v in J(sec.get("/api/security/sender/" + rid)).items() if k in ("admission_no", "name")})
jane.post("/api/sos", json={"node": "westGate"}); print("SOS shows student:", J(sec.get("/api/security/sos"))["sos"][0]["student"])
# disable -> immediately locked out; reset -> must reactivate
print("disable:", sec.post("/api/security/roster/SC211%2F1234%2F2024/disable").status_code, "-> jane now:", jane.get("/api/alerts").status_code)
print("enable:", sec.post("/api/security/roster/SC211%2F1234%2F2024/enable").status_code, "-> jane now:", jane.get("/api/alerts").status_code)
print("reset:", sec.post("/api/security/roster/SC211%2F5555%2F2024/reset").status_code, "-> peter now:", peter.get("/api/alerts").status_code)
print("peter reactivates:", peter.post("/api/auth/activate", json={"adm": "SC211/5555/2024", "proof": "Peter", "password": "newpass1"}).status_code)
print("remove:", sec.post("/api/security/roster/SC211%2F5555%2F2024/remove").status_code, "-> peter now:", peter.get("/api/alerts").status_code)
print("signout:", jane.post("/api/auth/logout").status_code, "->", jane.get("/api/alerts").status_code)
