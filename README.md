# SafeWalk Campus (+ AI Extension) — working prototype

Offline-first: C++ engines + Flask + scikit-learn. No internet or external services needed.

## Run
    g++ -O2 -std=c++17 -o cpp/router cpp/router.cpp && g++ -O2 -std=c++17 -o cpp/groups cpp/groups.cpp
    pip install flask scikit-learn
    python3 app.py            # http://localhost:5000 (students)   /security (Head of Security)
Security password: `security123` (change with `SAFEWALK_SECURITY_PASSWORD`). Phones on the same WiFi can use `http://<laptop-ip>:5000`.
`python3 tests_e2e.py`, `tests_sos.py`, `tests_auth.py`, `tests_groups.py`, `tests_audit.py`, `tests_assistant.py` and `tests_routing.py` run the whole demo workflow headlessly (it clears data files first).

## What maps to the concept notes
| Note | Where |
|---|---|
| Dijkstra with distance + safety weights (safest route offered) | `cpp/router.cpp` (reads `data/campus.txt`, `data/alerts.tsv`) |
| Time-window groups (**10-minute** windows), hash map keyed by destination+window, live headcount | `cpp/groups.cpp` |
| Security portal, official alerts (location, severity, reason, duration) | `app.py`, `templates/security.html` |
| Anonymous board; public vs restricted identity files | `data/reports_public.jsonl` (no identity) vs `data/reports_private.jsonl` (security-only; lookups audited in `audit.jsonl`) |
| Unverified reports visible instantly; only confirmed ones affect routing | board status badges; the router reads only `alerts.tsv` |
| Triage: TF-IDF + Naive Bayes severity, landmark/nickname location, cosine duplicates, quality flags | `ai/triage.py` |
| Hotspots: 3h sliding window, severity-weighted, distinct senders, human accepts | `ai/hotspot.py` |
| Offline assistant: TF-IDF intents, live data, "unsure" fallback, emergency redirect, never reveals senders | `ai/assistant.py` |
| Security corrections saved and used for retraining | `data/corrections.csv` |

## Groups, group chat and security view
- Groups use **10-minute windows** (change `WINDOW_MIN` in `app.py`). A group stays visible for 30 more minutes after its window ends (`GRACE_MIN`), so the walk itself is covered. Times are absolute, so groups work across midnight. Windows are fixed (e.g. 11:50-12:00), so use **Join this group** on an existing group instead of picking a time a minute apart.
- **Group chat:** only members of the same group can read or send messages (server-checked; outsiders get 403). Members appear by first name. Rate-limited (15 messages/minute). The chat tells students that security can read it.
- **Security:** *Walking groups* card (last 24 hours) lists every group; **Show members & chat** reveals names, admission numbers, anyone who joined then left, and the full chat. Each open is written to `data/audit.jsonl`. Join/leave history is kept in `data/group_log.jsonl`.

## Assistant
Offline and rule-based (explainable): finds places even with typos ("libary", "gate see"), works out start and destination, then answers from live data: greetings, safest routes with times, follow-ups, where-is and what-is-near, flagged places and alerts, is-X-safe, who is walking where, and how groups, chat, SOS, reporting and the safety score work. Unknown questions get suggestion buttons instead of a guess. `tests_assistant.py` runs 49 realistic questions.

## Safest route only
SafeWalk recommends the **safest** route only; the "fastest" option was removed on purpose so students are never nudged toward a riskier path. The C++ router still contains the distance-only mode (the tests use it as a reference), but the app, API and assistant never offer it. Safest cost = distance x (1 + 4 x risk), where risk combines base path risk and active alert penalties. `tests_routing.py` checks the C++ results against an independent Python implementation for every pair of places (1,456 checks, with and without alerts). If a student asks the assistant for the "fastest" way, it says so and gives the safest route.

## Group switching flags (security)
Every join, move to another time window and leave is kept in `data/group_log.jsonl`. A student who changes group **4 or more times within 24 hours** (moving to another window or leaving) appears in the **Group switching** card of the security portal, with a timeline of what they did. The Head of Security can **Mark reviewed** or **Dismiss** with a note; if the student keeps switching afterwards the flag returns as "needs review". Change the threshold with `SAFEWALK_SWITCH_LIMIT=3 python3 app.py`. Students are told in the app that security is notified when someone keeps changing groups; they never see flags. Viewing flags and every review is written to `data/audit.jsonl`.

## Group walk audit reports (security)
In the portal, **Group walk audit report** lets the Head of Security pick a date range (up to 93 days), optionally a destination and whether to include group chat, then:
- **View printable report** (`/security/report`): summary, flagged students, and every group walk with each member's joined/left times, outcome (kept the group, left, moved), messages sent and SOS during the walk. Use the browser's Print > Save as PDF.
- **Download CSV**: one row per student per group, for Excel/Sheets.
Reports contain names and admission numbers and are only available to the security login; each report is recorded in the audit log. Logic lives in `groupaudit.py`.

## Student accounts (genuine students only)
- Nobody can use SafeWalk unless their **admission number is on the roster**. The Head of Security imports it in the portal (**Student roster** card): CSV columns `admission_no,name,code` (see `data/students_sample.csv`). Re-importing updates names and keeps passwords.
- **First time:** the student opens the site, taps *First time? Activate*, and enters their admission number, a proof, and a new password. The proof is the registrar-issued `code` if the roster has one, otherwise a word of their name (surname). **Use codes for real use**: a surname is easy to guess, and the first person to activate an admission number owns it.
- **After that:** sign in with admission number + password. Passwords are stored hashed; sign-in is rate-limited (5 failures, then a 5-minute lockout).
- Security can **Reset password** (student re-activates), **Disable/Enable** (locks out immediately and removes their live dot) or **Remove** a student.
- **Anonymity is kept for everyone else:** warnings, groups and location dots carry only an anonymous ID (an HMAC of the admission number). Security can trace a report to a name only through *Trace sender* (logged in `data/audit.jsonl`). When a student presses **SOS**, security sees their name and admission number so they can be found and helped.
- Demo: `SAFEWALK_DEMO=1 python3 app.py` loads 4 fake students (e.g. `DEMO/0001/2026`, code `1111`).
- `data/secret.key` is generated on first run (session signing and anonymous IDs). Keep it private and never delete it on a live system, or students are signed out and their anonymous IDs change. Or set `SAFEWALK_SECRET`.
- For phones over WiFi, serve over HTTPS so passwords are not sent in clear text.

## Live location and SOS
- **Live location (opt-in):** students tick "Share my live location". Only the security portal sees it, as anonymous dots (short ID, no name), and it expires after 5 minutes without updates or when they switch it off.
- **SOS button (red, bottom-right):** 5-second countdown (cancel any time), optional note and callback number. Security sees a flashing alert at the top of the portal (plus a beep after clicking "Enable alarm sound"), the location, and can Acknowledge, Resolve, mark False alarm, or one-click issue an alert at that spot. The student sees when security acknowledged it and can cancel with "I'm safe".
- **Calibrate the map:** edit `data/geo.json` with the real lat/lng corners of your map, otherwise GPS dots will be placed wrongly. Set the real security number with `SAFEWALK_SECURITY_PHONE`.
- **Browsers only allow GPS on HTTPS or localhost.** Over plain `http://<laptop-ip>:5000` on a phone, GPS is blocked, so the page falls back to "pick where you are". For real GPS on phones, serve over HTTPS (e.g. a self-signed certificate with `flask run --cert`, or a reverse proxy such as Caddy).
- **Limit:** an offline server cannot text or call anyone. SOS reaches security only while the security portal is open on a device. A real deployment should add an SMS gateway or a guard-post phone.

## Notes
- Training data (`data/training_reports.csv`) is **synthetic**; the emergency number and GPS corners (`data/geo.json`) are demo placeholders. The campus graph in `data/campus.txt` was drawn from your campus map (27 places, 37 paths): **distances are estimates** from the picture and **base risks are starting values** for security to correct. Format: `N id|name|x|y|nicknames|label side` for places and `E a|b|metres|risk|bend points` for paths (bend points only change how the line is drawn).
- "Anonymous" sender = a per-device cookie token (no student login), so abuse is traceable by device, not name. Swap in student IDs for stronger accountability.
- Safest-mode cost = distance × (1 + 4 × risk); risk = base path risk + active alert penalties.
