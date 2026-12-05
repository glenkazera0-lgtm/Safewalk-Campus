"""Assistant battery: realistic student questions (incl. the ones that failed in testing). python3 tests_assistant.py"""
import app as A, os, time, students as S
for p in A.F.values(): open(p, "w").close()
if os.path.exists(S.PATH): os.remove(S.PATH)
S.import_csv("admission_no,name,code\nDEMO/0001/2026,Amina Wanjiru,1\nDEMO/0002/2026,Brian Otieno,2")
c = A.app.test_client(); c.post("/api/auth/activate", json={"adm": "DEMO/0001/2026", "proof": "1", "password": "pass1234"})
c2 = A.app.test_client(); c2.post("/api/auth/activate", json={"adm": "DEMO/0002/2026", "proof": "2", "password": "pass1234"})
A.add_alert("cafeteria", "high", "Robbery reported near the Cafeteria", 120, "official")
c2.post("/api/report", json={"text": "Two men following girls near Kapken"})
ws = (A.now_abs() // 10) * 10; x = time.localtime((ws + 5) * 60)
c2.post("/api/group/join", json={"dest": "westGate", "time": f"{x.tm_hour:02d}:{x.tm_min:02d}"})
last = {}
def ask(q, frm="library", keep=False):
    r = c.post("/api/chat", json={"question": q, "from": frm, "last": last if keep else {}}).get_json()
    if r.get("route"): last.update({"from": r["route"]["from"], "to": r["route"]["to"]})
    return r
# (question, expected intent, text must contain)
T = [("HI", "greeting", "SafeWalk assistant"), ("hello there", "greeting", ""), ("Habari", "greeting", ""),
 ("TELL ME THE PLACES THAT ARE FLAGGED IN THE MAP", "flagged", "Cafeteria"),
 ("which places are dangerous", "flagged", "Kapken"), ("any alerts?", "flagged", "Robbery"), ("what is happening on campus", None, ""),
 ("Where is the main gate?", "place", "Main Gate"), ("where's lexis", "place", "Lexis"), ("what is near the library", "place", "Library"),
 ("tell me about men's hostel", "place", "Men's Hostel"), ("west gate", "place", "West Gate"),
 ("safest route from library to west gate", "route", "Safest route"), ("fastest route from library to west gate", "route", "only recommends the safest"),
 ("quickest way to men's hostel", "route", "only recommends the safest"), ("how do I get to guest house", "route", "Starting from Library"),
 ("compare safest and fastest from main gate to west gate", "route", "Safest route"), ("how long from library to female hostel", "route", "minutes"),
 ("from lexis to the cafeteria", "route", "Lexis"), ("take me to lawSchool block", "route", "Law School"),
 ("route from libary to gate see", "route", "Library"), ("shortest path to Kapken", "route", "Safest route"),
 ("is west gate safe", "is_safe", "West Gate"), ("is the cafeteria safe right now?", "is_safe", "official alert"), ("is Kapken dangerous", "is_safe", "unverified"), ("is Summit safe", "is_safe", "Summit"),
 ("is anyone walking to west gate", "group", "1 student"), ("who is leaving for men's hostel", "group", "No one"), ("any groups?", "group", "West Gate"),
 ("how do I join a group", "group_help", "Join group"), ("how do I chat with my group", "chat_help", "Only members"),
 ("how does SOS work", "sos_help", "countdown"), ("what is the panic button", "sos_help", ""), ("how do I report something", "report_help", "Warnings tab"),
 ("what does the safety score mean", "score_help", "0 to 100"), ("what does unverified mean", "score_help", "Unverified"),
 ("who sent the report about Kapken", "privacy", "anonymous"), ("I am being followed", "emergency", "SOS"), ("someone is attacking me help me", "emergency", "SOS"),
 ("what can you do", "help", "offline"), ("are you a bot", "help", ""), ("thanks", "thanks", ""), ("bye", "bye", ""),
 ("gate", "clarify", "Which gate"), ("hostel", "clarify", "Which hostel"), ("what is the capital of france", "unknown", "won't guess"), ("asdfgh", "unknown", "")]
bad = 0
for q, exp, must in T:
    r = ask(q)
    ok = (exp is None or r["intent"] == exp) and must.lower() in r["text"].lower()
    if not ok: bad += 1
    print(("OK  " if ok else "FAIL"), f"[{r['intent']}]", q, "->", r["text"][:150].replace("\n", " ") if not ok or "-v" in os.sys.argv else "")
# follow-ups with memory of the last route
ask("safest route from library to west gate", keep=True)
for q, must in [("and the fastest?", "only recommends the safest"), ("how long does it take?", "minutes")]:
    r = ask(q, keep=True); ok = r["intent"] == "route" and must.lower() in r["text"].lower(); bad += (not ok)
    print("OK  " if ok else "FAIL", "[follow-up]", q, "->", r["text"][:110] if not ok else "")
print(f"{len(T) + 2} questions, {bad} failures")

# the fastest option is gone: no answer may offer or compare a fastest route
for q in ["fastest route from library to west gate", "safest route from library to west gate", "how long from library to female hostel", "what can you do", "hi"]:
    t = ask(q)["text"].lower()
    assert "fastest route:" not in t and "saves" not in t and "points lower" not in t, (q, t)
print("no fastest route is ever offered")
