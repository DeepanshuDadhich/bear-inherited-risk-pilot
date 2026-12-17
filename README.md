# BEAR inherited supply chain risk: a small pilot

A quick experiment I ran before applying to the OpenSSF BEAR LFX mentorship project
"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems".

The question: do packages with good OpenSSF Scorecard scores still depend on weak or vulnerable packages?

## What it does

For 16 popular packages (8 npm, 8 PyPI), `bear_pilot.py`:

1. gets the resolved dependency tree of the newest version from deps.dev
2. maps each dependency to its source repository (deps.dev related projects)
3. reads that repository's Scorecard result (served by deps.dev)
4. checks the exact installed version against OSV

It writes `out/nodes.csv` (one row per root and dependency) and `out/summary.md`.

    python3 bear_pilot.py           # full run, about 5-10 minutes, standard library only
    python3 bear_pilot.py summary   # rebuild the summary from out/nodes.csv

## What I found (16 roots, run on 17 Dec 2026)

- **Good scores, weak trees.** express scores 8.5, but 23 of its 53 scored dependencies are below 5. axios scores 7.7, and 15 of its 19 scored dependencies are below 5. PyPI trees were much smaller (2 to 14 dependencies).
- **Worse further down.** 43% of scored direct dependencies were below 5, and 66 to 70% at depths 2 to 4.
- **Missing data is big.** 22% of dependency rows had no Scorecard result, three roots (mongoose, fastapi, boto3) returned no dependency graph, and the Scorecard results were about 115 days old. Low-scoring share is 49% if unknowns are fine and 72% if unknowns are weak.
- **Shared weak points.** `debug` (2.6) sits under 6 of the 8 npm roots. Many shared low scorers are tiny helpers (has-flag, is-glob) that are likely finished rather than abandoned, which Scorecard's Maintained check can't tell apart.
- **Few vulnerabilities at the newest versions** (5 rows). Real projects pin older versions, so lockfile versions matter more than the latest release.
- **Score follows popularity.** Median stars: about 9,950 for repos scoring 7+, about 200 for repos below 5.

## Limits

16 roots is far too small to conclude anything. Results use the newest version of each root, deps.dev's cached Scorecard data, and a single cutoff of 5. A dependency is counted once per root that reaches it.
