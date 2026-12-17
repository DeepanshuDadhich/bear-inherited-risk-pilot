"""
BEAR pilot: do well-scored packages inherit risk from their dependencies?

For a small set of popular npm and PyPI packages this script:
  1. gets each package's resolved dependency tree from deps.dev
  2. maps every dependency to its source repository (deps.dev related projects)
  3. reads the OpenSSF Scorecard result for that repository (via deps.dev)
  4. checks the exact installed version against OSV for known vulnerabilities
and writes:
  out/nodes.csv   one row per (root, dependency)
  out/summary.md  answers to the three BEAR questions for this small sample

Only the Python standard library is used. Run:  python3 bear_pilot.py
Responses are cached in .cache/, so a second run is fast.
"""
import csv
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha1

ROOTS = {
    "NPM": ["express", "axios", "webpack", "eslint", "jest", "mongoose", "nodemon", "socket.io"],
    "PYPI": ["requests", "flask", "django", "fastapi", "pandas", "scikit-learn", "boto3", "celery"],
}
OSV_ECOSYSTEM = {"NPM": "npm", "PYPI": "PyPI"}
LOW = 5.0            # a dependency "scores low" below this overall Scorecard score
WELL_SCORED = 7.0    # a root "scores well" at or above this
CHECKS = ["Maintained", "Code-Review", "Security-Policy", "Branch-Protection", "Token-Permissions",
          "Dangerous-Workflow", "Pinned-Dependencies", "Signed-Releases", "Fuzzing", "SAST",
          "CII-Best-Practices", "Binary-Artifacts", "Dependency-Update-Tool", "License",
          "Packaging", "CI-Tests", "Contributors", "Vulnerabilities"]

DEPS = "https://api.deps.dev/v3"
OSV = "https://api.osv.dev/v1/querybatch"
CACHE = ".cache"
os.makedirs(CACHE, exist_ok=True)
os.makedirs("out", exist_ok=True)


def q(s):
    return urllib.parse.quote(s, safe="")


def http(url, body=None, tries=4):
    key = os.path.join(CACHE, sha1((url + (json.dumps(body) if body else "")).encode()).hexdigest() + ".json")
    if os.path.exists(key):
        with open(key) as f:
            return json.load(f)
    data = json.dumps(body).encode() if body is not None else None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                                  "User-Agent": "bear-pilot"})
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                out = None
                break
            if i == tries - 1:
                print(f"  ! {e.code} {url}", file=sys.stderr)
                return None
        except Exception as e:  # network hiccup
            if i == tries - 1:
                print(f"  ! {e} {url}", file=sys.stderr)
                return None
        time.sleep(1.5 * (i + 1))
    with open(key, "w") as f:
        json.dump(out, f)
    return out


def default_version(system, name):
    d = http(f"{DEPS}/systems/{system}/packages/{q(name)}")
    if not d:
        return None
    for v in d.get("versions", []):
        if v.get("isDefault"):
            return v["versionKey"]["version"]
    return None


def tree(system, name, version):
    """Return [(dep_name, dep_version, depth)] including the root at depth 0."""
    d = http(f"{DEPS}/systems/{system}/packages/{q(name)}/versions/{q(version)}:dependencies")
    if not d:
        return [(name, version, 0)], "no graph"
    nodes = d.get("nodes", [])
    adj = defaultdict(list)
    for e in d.get("edges", []):
        adj[e["fromNode"]].append(e["toNode"])
    depth = {0: 0}
    dq = deque([0])
    while dq:
        n = dq.popleft()
        for m in adj[n]:
            if m not in depth:
                depth[m] = depth[n] + 1
                dq.append(m)
    out = []
    for i, n in enumerate(nodes):
        vk = n["versionKey"]
        out.append((vk["name"], vk["version"], depth.get(i, -1)))
    errs = d.get("error") or ""
    return out, errs


def source_repo(system, name, version):
    d = http(f"{DEPS}/systems/{system}/packages/{q(name)}/versions/{q(version)}")
    if not d:
        return None
    for p in d.get("relatedProjects", []):
        if p.get("relationType") == "SOURCE_REPO":
            return p["projectKey"]["id"]
    return None


def scorecard(repo):
    if not repo:
        return None
    d = http(f"{DEPS}/projects/{q(repo)}")
    if not d:
        return {"status": "repo not found"}
    sc = d.get("scorecard")
    if not sc:
        return {"status": "no scorecard", "stars": d.get("starsCount")}
    return {
        "status": "ok",
        "overall": sc.get("overallScore"),
        "date": (sc.get("date") or "")[:10],
        "checks": {c["name"]: c.get("score") for c in sc.get("checks", [])},
        "stars": d.get("starsCount"),
    }


def osv_batch(items):
    """items: list of (system, name, version) -> {item: [vuln ids]}"""
    res = {}
    for i in range(0, len(items), 500):
        chunk = items[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": OSV_ECOSYSTEM[s]}, "version": v}
                            for s, n, v in chunk]}
        d = http(OSV, body) or {}
        for it, r in zip(chunk, d.get("results", [{}] * len(chunk))):
            res[it] = [v["id"] for v in (r or {}).get("vulns", [])]
    return res


def main():
    pool = ThreadPoolExecutor(8)
    rows = []          # (system, root, dep, version, depth)
    root_info = {}
    for system, names in ROOTS.items():
        for name in names:
            ver = default_version(system, name)
            if not ver:
                print(f"skip {system}/{name}: no default version")
                continue
            deps, err = tree(system, name, ver)
            root_info[(system, name)] = {"version": ver, "graph_error": err}
            print(f"{system:5} {name}@{ver}: {len(deps) - 1} dependencies")
            for dn, dv, depth in deps:
                rows.append((system, name, dn, dv, depth))

    pkgs = sorted({(s, d, v) for s, _, d, v, _ in rows})
    print(f"\n{len(pkgs)} unique package versions. Mapping to repos...")
    repos = dict(zip(pkgs, pool.map(lambda p: source_repo(*p), pkgs)))
    uniq_repos = sorted({r for r in repos.values() if r})
    print(f"{len(uniq_repos)} unique repos. Reading Scorecard results...")
    scores = dict(zip(uniq_repos, pool.map(scorecard, uniq_repos)))
    print("Checking OSV...")
    vulns = osv_batch(pkgs)

    today = datetime.now(timezone.utc).date()
    with open("out/nodes.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ecosystem", "root", "package", "version", "depth", "repo", "scorecard_status",
                    "overall", "scorecard_date", "age_days", "stars", "osv_count", "osv_ids"] + CHECKS)
        for s, root, d, v, depth in rows:
            repo = repos.get((s, d, v))
            sc = scores.get(repo) if repo else None
            status = "no repo link" if not repo else sc["status"]
            ok = sc and sc["status"] == "ok"
            age = (today - datetime.strptime(sc["date"], "%Y-%m-%d").date()).days if ok and sc["date"] else ""
            ids = vulns.get((s, d, v), [])
            w.writerow([s, root, d, v, depth, repo or "", status,
                        sc["overall"] if ok else "", sc["date"] if ok else "", age,
                        (sc or {}).get("stars", "") if sc else "", len(ids), " ".join(ids)]
                       + [(sc["checks"].get(c, "") if ok else "") for c in CHECKS])
    summarize()


def summarize():
    rows = list(csv.DictReader(open("out/nodes.csv")))
    num = lambda x: float(x) if x not in ("", None) else None
    L = []
    P = L.append
    P("# BEAR pilot summary\n")
    P(f"Run on {datetime.now(timezone.utc).date()} with deps.dev + OSV. LOW = overall < {LOW}, "
      f"well-scored root = overall >= {WELL_SCORED}.\n")

    # --- coverage
    deps = [r for r in rows if r["depth"] != "0"]
    by_status = Counter(r["scorecard_status"] for r in deps)
    P("## Coverage (all dependency rows, depth >= 1)\n")
    P(f"- dependency rows: {len(deps)}")
    for k, v in by_status.most_common():
        P(f"- {k}: {v} ({100 * v / max(len(deps), 1):.0f}%)")
    ages = [int(r["age_days"]) for r in rows if r["age_days"]]
    if ages:
        P(f"- Scorecard result age: median {statistics.median(ages):.0f} days, max {max(ages)} days")
    P("")

    # --- Q1 common gaps (unique repos per ecosystem)
    P("## Q1. Which checks fail most? (unique repos, score < 5 = fail, -1 = inconclusive)\n")
    for eco in ("NPM", "PYPI"):
        seen = {}
        for r in rows:
            if r["ecosystem"] == eco and r["scorecard_status"] == "ok":
                seen[r["repo"]] = r
        P(f"**{eco}** ({len(seen)} repos)\n")
        P("| check | fail % | inconclusive % |")
        P("|---|---|---|")
        stats = []
        for c in CHECKS:
            vals = [num(r[c]) for r in seen.values() if r[c] != ""]
            if not vals:
                continue
            inc = sum(1 for v in vals if v < 0)
            valid = [v for v in vals if v >= 0]
            fail = sum(1 for v in valid if v < 5)
            stats.append((100 * fail / max(len(valid), 1), 100 * inc / len(vals), c))
        for fp, ip, c in sorted(stats, reverse=True):
            P(f"| {c} | {fp:.0f}% | {ip:.0f}% |")
        P("")

    # --- Q2 hidden risk per root
    P("## Q2. Do well-scored roots inherit risk?\n")
    P("| root | root score | deps | scored | low-scoring | unknown | with OSV vulns | weakest dep | max depth |")
    P("|---|---|---|---|---|---|---|---|---|")
    roots = defaultdict(list)
    for r in rows:
        roots[(r["ecosystem"], r["root"])].append(r)
    for (eco, root), rs in sorted(roots.items()):
        self_ = [r for r in rs if r["depth"] == "0"]
        rscore = num(self_[0]["overall"]) if self_ else None
        ds = [r for r in rs if r["depth"] != "0"]
        scored = [r for r in ds if r["overall"] != ""]
        low = [r for r in scored if num(r["overall"]) < LOW]
        unk = [r for r in ds if r["overall"] == ""]
        vul = [r for r in ds if int(r["osv_count"]) > 0]
        weakest = min(scored, key=lambda r: num(r["overall"]), default=None)
        wtxt = f'{weakest["package"]} ({weakest["overall"]})' if weakest else "-"
        mark = " *" if rscore is not None and rscore >= WELL_SCORED else ""
        P(f"| {eco}/{root}{mark} | {rscore if rscore is not None else '?'} | {len(ds)} | {len(scored)} | "
          f"{len(low)} | {len(unk)} | {len(vul)} | {wtxt} | {max((int(r['depth']) for r in ds), default=0)} |")
    P("\n`*` = well-scored root. Each dependency is counted once per root.\n")

    # by depth
    P("Low-scoring share by depth (all roots):\n")
    P("| depth | deps | scored | low-scoring % of scored | unknown % |")
    P("|---|---|---|---|---|")
    byd = defaultdict(list)
    for r in deps:
        byd[int(r["depth"])].append(r)
    for d in sorted(byd):
        rs = byd[d]
        sc = [r for r in rs if r["overall"] != ""]
        lo = [r for r in sc if num(r["overall"]) < LOW]
        P(f"| {d} | {len(rs)} | {len(sc)} | {100 * len(lo) / max(len(sc), 1):.0f}% | "
          f"{100 * (len(rs) - len(sc)) / len(rs):.0f}% |")
    P("")

    # unknown sensitivity
    all_low = sum(1 for r in deps if r["overall"] != "" and num(r["overall"]) < LOW)
    unknown = sum(1 for r in deps if r["overall"] == "")
    P(f"Missing-data range: if every unknown is fine, {100 * all_low / max(len(deps), 1):.0f}% of dependency rows "
      f"are low-scoring; if every unknown is weak, {100 * (all_low + unknown) / max(len(deps), 1):.0f}%.\n")

    # --- Q3 shared weak points
    P("## Q3. Shared weak points (weak = overall < 5 or a known OSV vuln at the installed version)\n")
    reach = defaultdict(set)
    info = {}
    for r in deps:
        weak = (r["overall"] != "" and num(r["overall"]) < LOW) or int(r["osv_count"]) > 0
        if weak:
            k = (r["ecosystem"], r["package"])
            reach[k].add(r["root"])
            info[k] = (r["overall"] or "?", r["osv_count"], r["Maintained"])
    P("| package | roots reaching it | overall | OSV vulns | Maintained |")
    P("|---|---|---|---|---|")
    for k, rs in sorted(reach.items(), key=lambda kv: -len(kv[1]))[:15]:
        o, v, m = info[k]
        P(f"| {k[0]}/{k[1]} | {len(rs)} | {o} | {v} | {m or '?'} |")
    P("")

    # popularity vs vulns (unique repos)
    pairs = {}
    for r in rows:
        if r["scorecard_status"] == "ok" and r["stars"]:
            pairs[r["repo"]] = (num(r["overall"]), int(float(r["stars"])))
    if len(pairs) > 5:
        hi = [s for o, s in pairs.values() if o >= WELL_SCORED]
        lo = [s for o, s in pairs.values() if o < LOW]
        if hi and lo:
            P(f"Popularity check: median stars for repos scoring >= {WELL_SCORED}: {statistics.median(hi):.0f}; "
              f"for repos scoring < {LOW}: {statistics.median(lo):.0f}.\n")

    open("out/summary.md", "w").write("\n".join(L))
    print("\n".join(L))
    print("\nWrote out/nodes.csv and out/summary.md")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "summary":
        summarize()
    else:
        main()
