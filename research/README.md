# Phase 2 research notes

This directory is the working record of the kernel phase: static audits,
hardware runs, reclaim inventories, and the negative results. The curated
summary is in the top-level [`README.md`](../README.md); this directory is the
evidence behind it.

## Start here

| File | Content |
|---|---|
| [`bug_class_coverage.md`](bug_class_coverage.md) | Living coverage matrix: every bug class, checked vs unchecked, evidence, ranked leads |
| [`hardware_results.md`](hardware_results.md) | Chronological lab log: one-call harness runs, beacons, outcomes |
| [`pivot_findings.md`](pivot_findings.md) | EVFILT -15 UAF, reclaim attempts, and the current blocker |
| [`reclaim_inventory.md`](reclaim_inventory.md) | User-controlled allocation / reclaim inventory (also `.csv`, `.json`) |
| [`kernel_landscape_1400.md`](kernel_landscape_1400.md) | Kernel image map and FreeBSD/Sony merge landscape |
| [`ws1_sony_syscalls.md`](ws1_sony_syscalls.md) | Workstream 1: Sony `namedobj` / `osem` / `physhm` surfaces |
| [`ws2_umtx.md`](ws2_umtx.md) | Workstream 2: `_umtx_op` / futex path |
| [`ws3_network.md`](ws3_network.md) | Workstream 3: socket / option / network-stack bugs |
| [`ws5_dumps.md`](ws5_dumps.md) | Dump provenance, symbols, and offset derivation |
| [`INDEX.md`](INDEX.md) | Index of every note in this directory |

The `subagent_*.md` files are independent audits written during the research.
They are kept in full, including the ones that found nothing.

## Labels

Notes use three confidence levels: **confirmed** (observed on hardware),
**static / instruction-level** (read from the image or proven in disassembly),
and **hypothesis** (untested). A `-1` return is "blocked or invalid", never
proof of absence unless errno was classified through a full stub.

## What is not here

No Sony firmware, kernel/libkernel dumps, SELF/PRX modules, console keys, or
third-party material. The local `dump/` tree, raw `host.log` beacons, scratch
decompilation, a third-party Telegram dump, and vendored exploit code are
deliberately excluded.

Older notes may still say "local-only"; that was the working rule while the
research was in progress. This repository is the published snapshot, but the
dump files those notes refer to remain local.
