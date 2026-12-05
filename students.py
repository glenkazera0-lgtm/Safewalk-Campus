"""Student roster: only admission numbers on the roster can activate an account and use SafeWalk.
Storage: data/students.json  { ADM: {name, code_hash?, pw_hash?, token, enabled, activated_ts} }"""
import csv, hashlib, hmac, io, json, os, re, threading, time
from werkzeug.security import generate_password_hash, check_password_hash

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
PATH = os.path.join(DATA, "students.json")
KEY_PATH = os.path.join(DATA, "secret.key")
_lock = threading.RLock()
ADM_RE = re.compile(r"^[A-Z0-9][A-Z0-9/_.\-]{3,23}$")


def secret():
    """Server secret for sessions + pseudonyms. Env var wins; else generated once and kept in data/secret.key."""
    if os.environ.get("SAFEWALK_SECRET"): return os.environ["SAFEWALK_SECRET"]
    if not os.path.exists(KEY_PATH):
        with open(KEY_PATH, "w") as f: f.write(os.urandom(32).hex())
        os.chmod(KEY_PATH, 0o600)
    return open(KEY_PATH).read().strip()


def norm(adm):
    return re.sub(r"\s+", "", (adm or "")).upper()


def pseudonym(adm):
    """Stable anonymous ID for an admission number; this is what reports, groups and locations carry."""
    return hmac.new(secret().encode(), norm(adm).encode(), hashlib.sha256).hexdigest()[:12]


def load():
    try: return json.load(open(PATH))
    except (OSError, ValueError): return {}


def save(d):
    tmp = PATH + ".tmp"; json.dump(d, open(tmp, "w"), indent=1); os.replace(tmp, PATH)


def get(adm):
    return load().get(norm(adm))


def by_token(tok):
    for adm, s in load().items():
        if s["token"] == tok: return adm, s
    return None, None


def import_csv(text):
    """Columns: admission_no, name[, code]. Merge into roster; keep existing passwords. Returns (added, updated, errors)."""
    rows = list(csv.reader(io.StringIO(text.strip())))
    if rows and rows[0] and "admission" in rows[0][0].lower(): rows = rows[1:]
    added = updated = 0; errors = []
    with _lock:
        d = load()
        for i, r in enumerate(rows, 1):
            if not r or not "".join(r).strip(): continue
            adm = norm(r[0]); name = (r[1].strip() if len(r) > 1 else "")[:80]; code = (r[2].strip() if len(r) > 2 else "")
            if not ADM_RE.match(adm): errors.append(f"line {i}: bad admission number '{r[0]}'"); continue
            if not name: errors.append(f"line {i}: name missing for {adm}"); continue
            s = d.get(adm)
            if s is None:
                s = d[adm] = {"name": name, "token": pseudonym(adm), "enabled": True, "pw_hash": None, "activated_ts": None}; added += 1
            else:
                s["name"] = name; updated += 1
            if code: s["code_hash"] = generate_password_hash(code)
        save(d)
    return added, updated, errors


# ---- brute-force protection (in memory) ----
_fails = {}
def throttled(key, limit=5, window=300):
    now = time.time(); _fails[key] = [t for t in _fails.get(key, []) if now - t < window]
    return len(_fails[key]) >= limit
def fail(key): _fails.setdefault(key, []).append(time.time())
def clear(key): _fails.pop(key, None)


def check_proof(s, proof):
    """Second factor for activation: the registrar-issued code if the roster has one, else a word of the student's name."""
    proof = (proof or "").strip()
    if not proof: return False
    if s.get("code_hash"): return check_password_hash(s["code_hash"], proof)
    return proof.lower() in [w.lower() for w in re.split(r"[\s,]+", s["name"]) if w]


def activate(adm, proof, password):
    adm = norm(adm)
    with _lock:
        d = load(); s = d.get(adm)
        if not s or not check_proof(s, proof): return None, "Admission number and details do not match our roster."
        if not s["enabled"]: return None, "This account is disabled. Please contact campus security."
        if s["pw_hash"]: return None, "Already activated. Sign in, or ask security to reset your password."
        if len(password or "") < 6: return None, "Choose a password of at least 6 characters."
        s["pw_hash"] = generate_password_hash(password); s["activated_ts"] = time.time(); save(d)
    return adm, None


def login(adm, password):
    adm = norm(adm); s = load().get(adm)
    if not s or not s["pw_hash"] or not check_password_hash(s["pw_hash"], password or ""):
        return None, "Wrong admission number or password."
    if not s["enabled"]: return None, "This account is disabled. Please contact campus security."
    return adm, None


def set_flag(adm, **kw):
    with _lock:
        d = load(); adm = norm(adm)
        if adm not in d: return False
        d[adm].update(kw); save(d); return True


def remove(adm):
    with _lock:
        d = load(); ok = d.pop(norm(adm), None) is not None; save(d); return ok


def listing(q="", limit=60):
    q = q.strip().lower(); d = load(); rows = []
    for adm, s in sorted(d.items()):
        if q and q not in adm.lower() and q not in s["name"].lower(): continue
        rows.append({"adm": adm, "name": s["name"], "activated": bool(s["pw_hash"]), "enabled": s["enabled"], "has_code": bool(s.get("code_hash"))})
    stats = {"total": len(d), "activated": sum(1 for s in d.values() if s["pw_hash"]), "disabled": sum(1 for s in d.values() if not s["enabled"])}
    return rows[:limit], stats, len(rows)
