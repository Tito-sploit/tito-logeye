Synthetic logs for the demo and the tests.

`auth.log`, `access.log` and `geo.csv` are hand-built fixtures, not captures from a real host.
They contain one of each behaviour the tool detects: brute force, password spray, a
distributed attack on one account, username enumeration, a login that succeeded after
failures, a direct root login, sudo and su failures, and web login brute force.

`report.md` and `report.json` are the output of:

    python3 logeye.py examples/auth.log examples/access.log --geo-csv examples/geo.csv \
        --expected-label Egypt --tz Africa/Cairo --year 2026 \
        --markdown examples/report.md --json examples/report.json
