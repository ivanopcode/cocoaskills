# Delivery plan

| Slice | LU | Requires | Acceptance |
|---|---:|---|---|
| P1.0 Architecture | 2 | Sources | Pin both sources and map contracts |
| P1.1 Config | 3 | P1.0 | Schema-1 read stability, atomic backed-up upgrade, lock enforcement |
| P1.2 Closure | 5 | 1 | Pinned bytes, source audit and deterministic resolution |
| P1.3 Lifecycle | 4 | 2 | Install, list, remove, update, compose, import and use through CLI |
| P1.4 Homes | 5 | 3 | Two homes, foreign marker, drift, restore and scrub controls |
| P1.5 Fragment and lease | 4 | 4 | Resolve and materialize. Conflicting writer refused throughout lifetime |
| P1.6 Run | 3 | 5 | Fake executable receives checked argv, env and exit status |
| P1.7 Providers | 3 | 6 | Profile defaults, secret references, native materialization and draft |
| P1.8 Adapters | 5 | 5 | Seed, trust and MCP coverage per environment |
| P1.9 Credentials and skills | 4 | 8 | Login readiness and containment under fake stores |
| P1.10 Commands | 5 | 3,5 | Protected receipt, exec, toolchain and v9 |
| P1.11 Lifecycle extensions | 5 | 5,10 | Recovery, generations, origin, project context, posture |
| P1.12 Vectors | 3 | 1–11 | Entry-point harness, checksums, family-level report |
| P2.1 Record and host | 4 | P1 | Restart, pause, exclusive lease, queued and unknown states |
| P2.2 Mail and headless | 4 | P2.1 | Compatibility fixture, MCP pull and fake mail transport |
| P2.3 Local control and plugins | 2 | P2.1 | Private endpoint, authenticated operations, protocol version |
| P3.1 Interface inventory | 2 | P2 | Per-version evidence for each mode |
| P3.2 Live delivery | 8 | P2, P3.1 | Fake protocol server accepts a turn after idle evidence |
| P3.3 Native and attach | 3 | P3.1 | Supported external entry, no terminal injection |
| P3.4 GUI launch and delivery | 5 | P3.1 | Protected per-profile instance, observable holder, probe ledger |
| P4 Drafts | 2 | P1–3 evidence | Book text, provider amendment and station notes |

The requested envelope was 45–60 LU for P1, 8–12 for P2, 15–25 for P3, and 2–3 for P4. The planned slice values above are estimates within that envelope. Four execution slots allowed independent profile, environment, host and integration work with cross-review. Offline recovery in lieu of commit signing, attended GUI probes, account comparisons and operator cutover are separate from development time.

The estimate totals 81 LU across the original slices. The longest dependency chain totals 56 LU at the stated four-slot width. These planning values use the owner’s LU definition, without equating elapsed tool wait time to delivered engineering cycles.
