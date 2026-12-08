# Tools

Optional offline utilities. None are used by `host.py`.

| Tool | Purpose |
|---|---|
| `parse_probe_log.py` | Summarize `POC_RESULT` / `POC_OUT` / `POC_ERRNO` beacons from a `host.py` log |
| `test_probe_plan.js` | Offline sanity test for `payload.probe.js` (pipe and fallback call plans) |
| `test_winner_scan.js` | Offline test for the `WINNER_SCAN` carrier census in `arw.js` |
| `test_calibration_model.js` | Offline regression test for the linear `0xA0` pair-index model |
| `appcache_manifest_generator.py` | Generate an appcache manifest for the User Guide offline cache |
| `analyze_reach.py` | Offline syscall-reachability scan; needs `dump/ghidra_out/functions_full.csv` (not published) |
| `reclaim_scan.py` | Scan a kernel image for allocation/reclaim sites; needs local dumps |
| `reclaim_merge.py` | Merge/annotate reclaim scan output |
| `reclaim_query.py` | Query the reclaim inventory (`research/reclaim_inventory.json`) |
| `gh_wheel_timing.py` | Ghidra script for timing the wheel/expiry paths; needs a local Ghidra project |

The tests run from the repository root:

```sh
node tools/test_winner_scan.js
node tools/test_calibration_model.js
node tools/test_probe_plan.js
python3 tools/parse_probe_log.py host.log
```
