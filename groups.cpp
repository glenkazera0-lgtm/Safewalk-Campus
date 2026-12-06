// SafeWalk group coordination engine: hash-map keyed by destination + time window.
// usage: groups <requests.tsv> <window_minutes> <now_abs_minute> [grace_minutes]
// requests.tsv: student_token \t dest \t departure_abs_minute   (abs minute = minutes since the Unix epoch)
// A window stays listed until its end + grace (so a group that has already set off is still visible).
// output: GROUP \t dest \t window_start \t window_end \t count \t comma_separated_tokens   (abs minutes)
#include <bits/stdc++.h>
using namespace std;
int main(int argc, char** argv) {
    if (argc < 4) return 2;
    long W = atol(argv[2]), now = atol(argv[3]), grace = argc > 4 ? atol(argv[4]) : 0;
    if (W <= 0) return 2;
    unordered_map<string, vector<string>> groups;          // key: dest|windowStart
    ifstream in(argv[1]); string line;
    while (getline(in, line)) {
        vector<string> p; stringstream ss(line); string t;
        while (getline(ss, t, '\t')) p.push_back(t);
        if (p.size() < 3) continue;
        long start = (atol(p[2].c_str()) / W) * W;           // round down into a fixed window
        if (start + W + grace <= now) continue;              // window and grace period are over
        auto& v = groups[p[1] + "|" + to_string(start)];
        if (find(v.begin(), v.end(), p[0]) == v.end()) v.push_back(p[0]);
    }
    vector<pair<string, vector<string>>> out(groups.begin(), groups.end());
    sort(out.begin(), out.end());
    for (auto& [k, v] : out) {
        size_t bar = k.find('|'); long st = stol(k.substr(bar + 1));
        cout << "GROUP\t" << k.substr(0, bar) << "\t" << st << "\t" << st + W << "\t" << v.size() << "\t";
        for (size_t i = 0; i < v.size(); i++) cout << (i ? "," : "") << v[i];
        cout << "\n";
    }
}
