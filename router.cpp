// SafeWalk routing engine: Dijkstra with two cost models (fastest / safest).
// usage: router <campus.txt> <alerts.tsv> <from> <to> <fastest|safest> <now_epoch>
// alerts.tsv: id \t node \t severity(low|medium|high) \t expiry_epoch \t reason
#include <bits/stdc++.h>
using namespace std;

struct Location { string id, name; double x = 0, y = 0; };
struct Edge { int to; double dist; double risk; };
class Graph {
public:
    vector<Location> nodes;
    unordered_map<string, int> idx;
    vector<vector<Edge>> adj;
    vector<double> nodeRisk;       // extra risk from active alerts at a node
    vector<string> nodeAlert;
    void load(const string& f) {
        ifstream in(f); string line;
        while (getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            vector<string> p; stringstream ss(line.substr(2)); string t;
            while (getline(ss, t, '|')) p.push_back(t);
            if (line[0] == 'N') {
                idx[p[0]] = nodes.size();
                nodes.push_back({p[0], p[1], stod(p[2]), stod(p[3])});
            } else if (line[0] == 'E') {
                if (adj.size() < nodes.size()) adj.resize(nodes.size());
                int a = idx[p[0]], b = idx[p[1]];
                double d = stod(p[2]), r = stod(p[3]);
                adj[a].push_back({b, d, r}); adj[b].push_back({a, d, r});
            }
        }
        adj.resize(nodes.size());
        nodeRisk.assign(nodes.size(), 0); nodeAlert.assign(nodes.size(), "");
    }
    void loadAlerts(const string& f, long now) {
        ifstream in(f); string line;
        while (getline(in, line)) {
            vector<string> p; stringstream ss(line); string t;
            while (getline(ss, t, '\t')) p.push_back(t);
            if (p.size() < 4) continue;
            if (stol(p[3]) < now || !idx.count(p[1])) continue;   // expired / unknown
            double pen = p[2] == "high" ? 0.7 : p[2] == "medium" ? 0.4 : 0.2;
            int n = idx[p[1]];
            nodeRisk[n] = min(1.0, nodeRisk[n] + pen);
            nodeAlert[n] += (nodeAlert[n].empty() ? "" : ",") + p[0];
        }
    }
    double edgeRisk(int a, const Edge& e) const {
        return min(1.0, e.risk + nodeRisk[a] + nodeRisk[e.to]);
    }
};

int main(int argc, char** argv) {
    if (argc < 7) { cerr << "bad args\n"; return 2; }
    Graph g; g.load(argv[1]); g.loadAlerts(argv[2], atol(argv[6]));
    string from = argv[3], to = argv[4], mode = argv[5];
    if (!g.idx.count(from) || !g.idx.count(to)) { cout << "ERROR unknown location\n"; return 1; }
    int n = g.nodes.size(), s = g.idx[from], t = g.idx[to];
    vector<double> best(n, 1e18); vector<int> prev(n, -1);
    priority_queue<pair<double,int>, vector<pair<double,int>>, greater<>> pq;
    best[s] = 0; pq.push({0, s});
    const double K = 4.0; // how strongly the safest mode penalises risk
    while (!pq.empty()) {
        auto [d, u] = pq.top(); pq.pop();
        if (d > best[u]) continue;
        for (auto& e : g.adj[u]) {
            double w = (mode == "safest") ? e.dist * (1 + K * g.edgeRisk(u, e)) : e.dist;
            if (best[u] + w < best[e.to]) { best[e.to] = best[u] + w; prev[e.to] = u; pq.push({best[e.to], e.to}); }
        }
    }
    if (best[t] > 1e17) { cout << "ERROR no path\n"; return 1; }
    vector<int> path; for (int v = t; v != -1; v = prev[v]) path.push_back(v);
    reverse(path.begin(), path.end());
    double dist = 0, rw = 0; set<string> alerts;
    for (size_t i = 0; i + 1 < path.size(); i++) {
        for (auto& e : g.adj[path[i]]) if (e.to == path[i+1]) {
            dist += e.dist; rw += e.dist * g.edgeRisk(path[i], e); break;
        }
        for (int v : {path[i], path[i+1]}) if (!g.nodeAlert[v].empty()) alerts.insert(g.nodeAlert[v]);
    }
    double avg = dist > 0 ? rw / dist : 0;
    cout << "PATH"; for (int v : path) cout << " " << g.nodes[v].id; cout << "\n";
    cout << "DIST " << (int)dist << "\n";
    cout << "MINUTES " << (int)ceil(dist / 80.0) << "\n";            // ~80 m/min walking
    cout << "SAFETY " << (int)round(100 * (1 - avg)) << "\n";
    cout << "ALERTS"; for (auto& a : alerts) cout << " " << a; cout << "\n";
    return 0;
}
