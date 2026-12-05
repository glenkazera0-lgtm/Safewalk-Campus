"""Verifies the C++ router (fastest AND safest) against an independent Python implementation for every pair of places."""
import heapq, itertools, os, subprocess, tempfile, time
from ai.common import NODES, EDGES, CAMPUS
ROUTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cpp", "router")
PEN = {"low": .2, "medium": .4, "high": .7}

def py_route(a, b, mode, alerts):
    nr = {n: 0.0 for n in NODES}
    for node, sev in alerts: nr[node] = min(1.0, nr[node] + PEN[sev])
    adj = {n: [] for n in NODES}
    for e in EDGES:
        r = min(1.0, e["risk"] + nr[e["a"]] + nr[e["b"]])
        adj[e["a"]].append((e["b"], e["dist"], r)); adj[e["b"]].append((e["a"], e["dist"], r))
    best = {n: 1e18 for n in NODES}; best[a] = 0; pq = [(0, a)]
    while pq:
        d, u = heapq.heappop(pq)
        if d > best[u]: continue
        for v, dist, r in adj[u]:
            w = dist if mode == "fastest" else dist * (1 + 4 * r)
            if d + w < best[v] - 1e-9: best[v] = d + w; heapq.heappush(pq, (best[v], v))
    return best[b]

def cpp_route(a, b, mode, alerts):
    with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as f:
        for i, (n, s) in enumerate(alerts): f.write(f"T{i}\t{n}\t{s}\t{int(time.time())+999}\treason\n")
    out = subprocess.run([ROUTER, CAMPUS, f.name, a, b, mode, str(int(time.time()))], capture_output=True, text=True).stdout.splitlines()
    os.unlink(f.name); d = {l.split()[0]: l.split()[1:] for l in out}
    path = d["PATH"]; dist = int(d["DIST"][0])
    # recompute the path's own cost in python to check the path printed is really the claimed optimum
    nr = {n: 0.0 for n in NODES}
    for node, sev in alerts: nr[node] = min(1.0, nr[node] + PEN[sev])
    edge = {frozenset((e["a"], e["b"])): e for e in EDGES}; cost = 0; real = 0
    for x, y in zip(path, path[1:]):
        e = edge[frozenset((x, y))]; r = min(1.0, e["risk"] + nr[x] + nr[y])
        real += e["dist"]; cost += e["dist"] * (1 if mode == "fastest" else 1 + 4 * r)
    assert real == dist, (a, b, mode, real, dist)
    return cost, dist, path

bad = 0; n = 0
scen = [[], [("cafeteria", "high")], [("summit", "medium"), ("westGate", "low")], [("chapel", "high"), ("highSchool", "high")]]
for alerts in scen:
    for a, b in itertools.permutations(NODES, 2):
        for mode in ("fastest", "safest"):
            cc, dist, path = cpp_route(a, b, mode, alerts); pc = py_route(a, b, mode, alerts); n += 1
            if abs(cc - pc) > 1e-6: bad += 1; print("MISMATCH", a, b, mode, alerts, cc, pc, path)
        f = cpp_route(a, b, "fastest", alerts)[1]; s = cpp_route(a, b, "safest", alerts)[1]
        if f > s: bad += 1; print("fastest longer than safest?!", a, b, f, s)
print(f"{n} route checks, {bad} problems")
