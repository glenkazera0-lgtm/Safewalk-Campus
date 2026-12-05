"""Group-walk auditing: switch detection and audit reports.

Pure functions over the append-only group log (data/group_log.jsonl), so they can be tested without a server.
A log row is {"ts", "token", "dest", "dep", "action": "join"|"leave"}; "dep" is the absolute departure minute.
Chat rows are {"gid", "ts", "tok", "text"}; SOS events are the latest state per id.
"""
import time

LOOKBACK_H = 24


def _win(dep, w):
    return (dep // w) * w


def replay(glog, w):
    """Replay the join/leave log into membership entries and 'change' events.

    entry:  token, dest, win (window start, absolute minute), joined_ts, left_ts, outcome
            outcome = stayed (kept the plan to the end) | left | switched (moved to another window of the same destination)
    change: token, dest, ts, kind ('switch' | 'leave'), from_win, to_win
    A plan whose window has already finished is not an active plan, so joining something new afterwards is not a switch.
    """
    entries, changes, cur = [], [], {}
    for e in sorted(glog, key=lambda x: x["ts"]):
        key = (e["token"], e["dest"])
        c = cur.get(key)
        if c is not None and c["win"] + w <= int(e["ts"] // 60):       # that walk is over: plan completed
            c["outcome"] = "stayed"; entries.append(c); cur.pop(key); c = None
        if e["action"] == "join":
            nw = _win(e["dep"], w)
            if c is not None and c["win"] == nw:
                continue                                              # same group again: nothing changed
            if c is not None:
                c.update(left_ts=e["ts"], outcome="switched"); entries.append(c)
                changes.append({"token": e["token"], "dest": e["dest"], "ts": e["ts"], "kind": "switch", "from_win": c["win"], "to_win": nw})
            cur[key] = {"token": e["token"], "dest": e["dest"], "win": nw, "joined_ts": e["ts"], "left_ts": None, "outcome": None}
        elif e["action"] == "leave" and c is not None:
            c.update(left_ts=e["ts"], outcome="left"); entries.append(c); cur.pop(key)
            changes.append({"token": e["token"], "dest": e["dest"], "ts": e["ts"], "kind": "leave", "from_win": c["win"], "to_win": None})
    for c in cur.values():
        c["outcome"] = "stayed"; entries.append(c)
    return entries, changes


def rolling_peak(times, hours=LOOKBACK_H):
    """Largest number of events inside any rolling window of `hours` hours."""
    times, best, j = sorted(times), 0, 0
    for i, t in enumerate(times):
        while t - times[j] > hours * 3600: j += 1
        best = max(best, i - j + 1)
    return best


def current_flags(changes, now, limit, hours=LOOKBACK_H):
    """token -> its changes inside the last `hours`, for every student with at least `limit` of them."""
    by = {}
    for c in changes:
        if now - c["ts"] <= hours * 3600: by.setdefault(c["token"], []).append(c)
    return {t: sorted(cs, key=lambda c: c["ts"]) for t, cs in by.items() if len(cs) >= limit}


def flag_state(rec, count):
    """new = needs a look; reviewed/dismissed = handled. More switching after a review brings it back as new."""
    if not rec: return "new"
    if count > rec.get("count", 0): return "new"
    return rec.get("status", "new")


def _clock(ts):
    return time.strftime("%H:%M", time.localtime(ts))


def _day(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _wclock(win_min):
    return _clock(win_min * 60)


def describe_change(c, w, names):
    d = names.get(c["dest"], c["dest"])
    if c["kind"] == "leave":
        return f"{_clock(c['ts'])} left the {d} group ({_wclock(c['from_win'])} to {_wclock(c['from_win'] + w)})"
    return (f"{_clock(c['ts'])} moved {d} from {_wclock(c['from_win'])} to {_wclock(c['to_win'])}")


def build_report(glog, gchat, sos, who, names, w, start_ts, end_ts, limit, include_chat=False, dest=None, grace=30):
    """Audit report for group walks whose window starts in [start_ts, end_ts).

    who(token) -> {"adm", "name"}; names: dest id -> place name; sos: iterable of latest SOS events.
    """
    entries, changes = replay(glog, w)
    unknown = {"adm": None, "name": "Unknown"}
    groups = {}
    for en in entries:
        if not (start_ts <= en["win"] * 60 < end_ts): continue
        if dest and en["dest"] != dest: continue
        groups.setdefault((en["dest"], en["win"]), []).append(en)
    chat_by = {}
    for m in gchat: chat_by.setdefault(m["gid"], []).append(m)
    sos = list(sos)
    per_student = {}                                                  # token -> changes inside the period
    for c in changes:
        if start_ts <= c["ts"] < end_ts and (not dest or c["dest"] == dest): per_student.setdefault(c["token"], []).append(c)
    flagged_tokens = {t for t, cs in per_student.items() if rolling_peak([c["ts"] for c in cs]) >= limit}

    out_groups = []
    for (d, win), ens in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        gid = f"{d}|{win}"; chat = sorted(chat_by.get(gid, []), key=lambda m: m["ts"])
        toks = {en["token"] for en in ens}
        walk_sos = [e for e in sos if e.get("sender") in toks and win * 60 <= e["ts"] <= (win + w + grace) * 60]
        sent = {}
        for m in chat: sent[m["tok"]] = sent.get(m["tok"], 0) + 1
        members = []
        for en in sorted(ens, key=lambda x: x["joined_ts"]):
            p = who(en["token"]) or unknown
            members.append({"name": p["name"], "adm": p["adm"], "joined": _clock(en["joined_ts"]), "joined_ts": en["joined_ts"],
                            "left": _clock(en["left_ts"]) if en["left_ts"] else "", "outcome": en["outcome"],
                            "messages": sent.get(en["token"], 0),
                            "sos": sum(1 for e in walk_sos if e["sender"] == en["token"]),
                            "changes_in_period": len(per_student.get(en["token"], [])),
                            "flagged": en["token"] in flagged_tokens})
        g = {"gid": gid, "dest": d, "dest_name": names.get(d, d), "date": _day(win * 60), "start": _wclock(win), "end": _wclock(win + w),
             "students": len(toks), "completed": sum(1 for en in ens if en["outcome"] == "stayed"),
             "left": sum(1 for en in ens if en["outcome"] == "left"), "switched_out": sum(1 for en in ens if en["outcome"] == "switched"),
             "messages": len(chat), "sos": len(walk_sos), "members": members}
        if include_chat:
            g["chat"] = [{"time": _clock(m["ts"]), "name": (who(m["tok"]) or unknown)["name"], "adm": (who(m["tok"]) or unknown)["adm"], "text": m["text"]} for m in chat]
        out_groups.append(g)

    flagged = []
    for t in sorted(flagged_tokens, key=lambda t: -len(per_student[t])):
        p = who(t) or unknown; cs = sorted(per_student[t], key=lambda c: c["ts"])
        flagged.append({"name": p["name"], "adm": p["adm"], "changes": len(cs), "peak_24h": rolling_peak([c["ts"] for c in cs]),
                        "timeline": [f"{_day(c['ts'])} " + describe_change(c, w, names) for c in cs]})
    all_members = [m for g in out_groups for m in g["members"]]
    summary = {"groups": len(out_groups), "student_slots": len(all_members), "distinct_students": len({(m["adm"], m["name"]) for m in all_members}),
               "completed": sum(g["completed"] for g in out_groups), "left": sum(g["left"] for g in out_groups),
               "switched_out": sum(g["switched_out"] for g in out_groups), "messages": sum(g["messages"] for g in out_groups),
               "sos": sum(g["sos"] for g in out_groups), "flagged_students": len(flagged)}
    return {"from": _day(start_ts), "to": _day(end_ts - 1), "limit": limit, "summary": summary, "groups": out_groups, "flagged": flagged}


CSV_COLUMNS = ["date", "window_start", "window_end", "destination", "group_id", "student_name", "admission_no", "joined_at",
               "outcome", "left_at", "messages_sent", "sos_during_walk", "group_changes_in_period", "flagged_for_switching"]


def csv_rows(report):
    """One row per student per group, ready for a spreadsheet."""
    for g in report["groups"]:
        for m in g["members"]:
            yield [g["date"], g["start"], g["end"], g["dest_name"], g["gid"], m["name"], m["adm"] or "", m["joined"], m["outcome"],
                   m["left"], m["messages"], m["sos"], m["changes_in_period"], "yes" if m["flagged"] else "no"]
