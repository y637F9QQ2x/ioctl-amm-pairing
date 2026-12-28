<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# ioctl-amm-pairing 1.0.1 (released) - set A measurement

## Copy and version used

- Released source: `git -C suite/ioctl-amm-pairing archive 1.0.1` extracted to
  `bn-measure/_released/ioctl-amm-pairing` (plugin.json version 1.0.1).
- Orchestrator status (`orch_status.py`, `--plugins-root bn-measure/_released`), saved at
  `bn-measure/runs/setA/ioctl-amm-pairing/orch_status.json`: version 1.0.1, location
  `bn-measure/_released/ioctl-amm-pairing`, released_copy true, binaryninja_imported false.
  The older `runs/factsA/_plan/orch_status.json` showed the workspace fallback, because the archive was not there yet.

## Routes

- Route A: not run. The released core (`core.crossjoin.analyze`) takes a collector dict. It cannot read PE bytes,
  and bn_adapter needs a live BinaryView. The only dict built from bytes is the oracle's own, so running the core on
  it would be circular. `answers/ioctl-amm-pairing/A/` does not exist.
- Route B: run. The facts HLIL text (`runs/factsA/<name>__<sha8>.json`, from /x/decompile) was converted to the
  collector dict shape with the converter script `amm_routeb.py`, which follows bn_adapter's rules: Options only when it is an
  HLIL constant; a previous-mode read means one of the four callees or any text containing
  RequestorMode/PreviousMode; a guard means `X->Flags & m` or `*(X + 2) & m` only when X is typed IO_STACK_LOCATION
  or named `*StackLocation`, or the inline `*(*(irp + 0xb8) + 2)`. Call-graph edges come from the facts callee
  edges. Then the released `core.crossjoin.analyze(data, Limits(max_pairings=4096))` ran.
  bn_adapter itself was NOT exercised, and the collector's behaviour is emulated from its source, not measured in BN.
- The answer key comes from `oracle.py <pe> <facts>`, run now and written to `bn-measure/answers/ioctl-amm-pairing/B/<name>.json`.
  Every plugin-only and oracle-only row was adjudicated by reading the facts HLIL and, for call sites, capstone.

## Files

| file | sha256 | route B | wall s (convert+core) | core s |
|---|---|---|---|---|
| clfs.sys 10.0.26100.10248 | c2d3b3321fdaf1a982189f19c03d7de77da46c700986d7e32d6e6f71084b1e06 | run | 0.345 | 0.001 |
| luafv.sys 10.0.26100.10248 | 119b17347065cbae78c00428cb12bf2b8b046f0e4ad126757d55263b2e501500 | run | 0.357 | 0.002 |
| srv2.sys 10.0.26100.10248 | 5a653a6c700393626bad6c96e87653cad9266a8dadb95aa4726c19425fd95419 | run | 0.373 | 0.002 |
| cimfs.sys 10.0.26100.10068 | e3ab74d68df6fbfc35fc97e7f696d8c8b3c9958570501b5b0127266b7b604db9 | run | 0.372 | 0.002 |
| xboxgip.sys 10.0.26100.10068 | 879b65f27f518d930ace3d98932c57f4ceb7764ba924d38bce6758c7c6c88992 | run | 0.316 | 0.001 |
| pvhdparser.sys 10.0.26100.1150 | 07c54dc7bb067672ceff5d37744d041f23cf5b2cc634c88a32017f149bf5d85c | run | 0.262 | 0.000 |
| spaceparser.sys, vhdmp.sys, vhdparser.sys, lunparser.sys, win32kfull.sys, globmerger.sys | - | not run (no facts) | - | - |

Plugin summaries: clfs 6 pairings / 2 initiators / 3 unguarded receivers; luafv 6/6/1; srv2 7/1/7; cimfs "at least 0 / at least 0 /
at least 4" (truncated); xboxgip 0/2/0; pvhdparser 2/1/2. Oracle summaries: clfs 12/3/4; luafv 0/10/0; srv2 0/1/0; cimfs 2/2/1; xboxgip 0/2/0; pvhdparser 0/2/0.
Every run completed and printed output. Each count matches the number of rows printed.

## Facts fidelity (capstone spot-check, 18 open call sites)

- All 18 facts call-site addresses are real `call [rip+IAT]` sites. Where HLIL shows a constant, it equals the stored
  immediate: clfs 0x140044134 0x101, srv2 0x14007e6d2 0x209, 0x140099944 0xc, xboxgip 0x14000ef58 0x101,
  pvhdparser 0x1c000ea9d 0x101, luafv 0x14000225a 0x100, luafv 0x14001571d 0x901 (stored via `[rax-0x78]`, which the oracle misses).
- At 6 sites the bytes store an immediate but BN HLIL prints a variable (`Options`/`Flags`): cimfs 0x140029a37 (0x1400299ba `mov [rsp+0x68],0x101`),
  0x14002a07d, 0x14002a1f1; luafv 0x140003e5f (imm 1), 0x14000463b (imm 1), 0x140024bf1 (imm 0xa01).
- Coverage gap: the facts cap is 60 subjects (clfs 169 skipped, luafv 22 skipped). So 2 initiator functions have no HLIL:
  clfs ClfsCreateSaclProtectedLogFile 0x14004eba6 and luafv LuafvCreateUserStorePath 0x140021b68. They are counted as
  misses but are a facts artifact, not a plugin defect.

## Scores (route B, 6 files; numerator/denominator)

| row kind | right / total |
|---|---|
| initiator | 12 / 12 |
| receiver_unguarded | 6 / 17 |
| receiver_guarded | 0 / 0 (none emitted; 2 real guarded handlers reported UNGUARDED) |
| candidate_pairing | 8 / 21 |
| none / no-pairings lines | 2 / 4 (cimfs "Initiators - none" and "No pairings" wrong) |
| summary_line (true counts) | 1 / 6 (6 / 6 consistent with rows printed) |
| truncation note + warnings | 3 / 3 |
| **all rows** | **32 / 63 = 50.8%** |

- Highest tier: no row has direct path = yes, so the top tier is the candidate_pairing rows: 8 / 21 = 38.1%.
- Required places: forced-access-check initiators 12 / 21 (12 / 19 without the facts gap) plus true previous-mode readers
  8 / 11 (clfs DeleteContainer is not counted: no facts HLIL). Total 20 / 32 = 62.5%.
- Documented cases (README forms: token-text or callee previous-mode read, AND of the IO_STACK_LOCATION Flags byte):
  readers 8 / 8, Flags guards 0 / 2. Total 8 / 10 = 80%; 6 / 10 with the right guarded/unguarded verdict.
- Undecided: 0 / 63 rows by correctness. The "indirect" value on the 8 correct pairings was not checked against a full call graph.
- Blind judging: all 63 rows were judged in fixed order (file order, then pairings, initiators, receivers, summary),
  from the HLIL text and bytes. The plugin prints no confidence.

## Pass/fail

| criterion | result |
|---|---|
| >=95% right in the top tier | FAIL (38.1%) |
| >=85% right overall | FAIL (50.8%) |
| >=85% required places | FAIL (62.5%) |
| >=80% documented cases | borderline: 80% found, 60% with the right verdict |
| no crash/hang/silent-cut/wrong-count | PASS with a caveat: cimfs prints "at least 0 initiator(s)" because a call-graph name over 512 chars set truncated |
| >=5 of top-20 worth following + shows something plain views do not | FAIL: 8 of 20 rows (3 distinct receivers) are worth a look, and xrefs to IoCreateFile* plus a text search for RequestorMode show the same just as fast |
| README / plugin.json sentences true | FAIL (see below) |

The set A verdict is FAIL.

## Concrete defects

1. Writes to RequestorMode are counted as previous-mode reads. Functions that build their own IRP and set
   `Irp->RequestorMode = 0` become UNGUARDED receivers and are paired. Examples: clfs `?ReadSector@CClfsContainer` 0x14006b6f7,
   `?QuerySecurityInformation@CClfsContainer` 0x1400798db; srv2 Smb2LeaseAcquireOrUpgrade 0x14000a6be, Smb2LeaseAcquire 0x140011bc8,
   Smb2RequestOplock 0x14002a47b, Smb2LeaseUpgrade 0x14002c9f0, Srv2BuildCoreOfSyncIoRequest 0x14005b163 (`result->RequestorMode = 0`);
   pvhdparser PVhdReadWriteIoIssueRetrieveStatusRequestFsctl 0x1c00037c7, PVhdReadWriteIo 0x1c000f5a7. That is 9 of 17 receiver rows
   and 13 of 21 pairing rows. Cause: bn_adapter `_visit` matches any STRUCT_FIELD/VAR text containing the name, including an assignment destination.
2. Untyped SL_FORCE_ACCESS_CHECK guards are missed, so properly guarded create handlers are reported UNGUARDED.
   - cimfs `?CommonCreate@CimFs` 0x140010056 has `if (arg2->RequestorMode == 0 && (*(Overlay_2 + 2) & 1) == 0)`, with Overlay = `arg2->Tail.Overlay.__offset(0x40)` (= +0xb8).
   - clfs `?Create@CClfsRequest` 0x14006d0b3 has `(*(r15 + 2) & 1) == 0`, with `r15 = *(rcx + 0xb8)`. It is UNGUARDED and paired with both clfs initiators.
   `_is_stack_location` accepts only a typed pointer, a *StackLocation name, or an inline `*(irp+0xb8)`.
3. Immediate Options that HLIL shows as a variable are dropped. cimfs has 0 initiators (truth 2: OpenFileSystemKernel 0x140029a37 and
   OpenRegionSetsKernel 0x14002a07d/0x14002a1f1, imm 0x101), so it prints "No pairings" where 6 pairings exist (2 initiators x
   DispatchControlIoctl, AsyncCachedRead, LockUserBuffer). luafv misses 4 (CheckAndCreateAdminDirectoryTree, CreateMirrorFile,
   ReadAndCacheSecurityDescriptor, DelayOrVirtualizeFile) and pvhdparser misses PVhdOpenDisk 0x1c000cabe.
4. Inlined KTHREAD.PreviousMode reads are missed. clfs CheckSecureAccess 0x1400342f7, ClfsCreateLogFile 0x14006e559
   (`RtlIsSandboxedToken(nullptr, *(*(gsbase + 0x188) + 0x232))`) and LoadContainerQ 0x14007826f (feeds SeAccessCheck AccessMode).
5. The lower bound can mislead. In cimfs, one call-graph name over 512 chars sets truncated, so the summary says "at least 0 initiator(s)" even though initiator collection was not capped.
6. The cross-product adds nothing. No reachability is supplied, so the 21 pairings are a Cartesian product; luafv repeats one receiver (LuafvPreCreate) 6 times.

## README / plugin.json sentences not true on these files

- README: "A Receiver is a function that reads the previous mode (Irp->RequestorMode or ExGetPreviousMode()) ..." Writes are counted (defect 1), and inlined reads are missed (defect 4).
- README: "It treats an AND or TEST_BIT of the IO_STACK_LOCATION Flags byte as a guard." Not true for untyped stack-location pointers (defect 2).
- README: "A driver that passes the forcing flag through a variable the collector cannot fold to a constant is not classified as an Initiator."
  This implies constant flags are classified. cimfs passes the immediate 0x101 and is not classified (defect 3).
- plugin.py command description: "Pair forced-access-check file opens with dispatch handlers that trust the requestor mode ..."
  9 of 17 receivers are IRP builders, not dispatch handlers.
- plugin.json Feature: "computes the reachable cross-product with a direct-call-path flag per pair". With the command, every function counts as reachable, so the pairs are not a reachability result.

## Weak point

ioctl-amm-pairing is not one of the listed weak points (security-verdict-discipline, driver-triage, double-fetch-userbuffer).

## Not verified

- bn_adapter inside Binary Ninja was not run. Defects 1 to 3 come from the adapter source plus the facts HLIL text.
- The 6 files without facts.
- OBJ_FORCE_ACCESS_CHECK in OBJECT_ATTRIBUTES for the 12 initiators (the plugin never resolves it).

## Set B decision

Independent deciding judge, 2026-12-29. Versions: RELEASED = `git archive 1.0.1` (3e501ad) extracted to
`bn-measure/_decideB/ioctl-amm-pairing/released`; FIXED = workspace HEAD 8dd09b8 ("Do not count stores to
RequestorMode as previous-mode reads"). Between the two, `core/` differs only in docstrings; the behavioural change is
in `bn_adapter._visit` (an HLIL_ASSIGN destination is no longer walked) plus README/plugin.json/command text.
Neither core imports binaryninja (grep, rc=1); our processes never imported it.

### Route and method

- Route A: not run (the core takes a collector dict; bn_adapter needs a live BinaryView).
- Route B: facts HLIL text -> collector dict -> `core.crossjoin.analyze(data, Limits(max_pairings=4096))`, with
  `bn-measure/_decideB/ioctl-amm-pairing/amm_decideB.py` (the set A converter plus a `fixed` mode that drops
  the destination of a plain `lhs = rhs` store, keeping its address operands and the source, as the new `_visit` does).
  bn_adapter was NOT exercised; the fix is measured only through this emulation of its source.
- The answer key comes from the frozen `oracle.py <pe> <facts>` on the same files (outputs `_decideB/ioctl-amm-pairing/out/*.oracle.json`).
  Every row where plugin and oracle differ was adjudicated from facts HLIL and capstone bytes
  (e.g. guards `test byte [rsi+2],1` ks 0x18004dc31, `test byte [r14+2],1` afd 0x1400170cc,
  `movzx edx,[rcx+2]; not dl; and dl,1` ntfs 0x1401d6742; prjflt Flags=1 via `lea eax,[r14+1]` 0x14000882a and
  `lea ecx,[rax+1]` 0x14002d86a, which the oracle's fold misses).

### Files

| file | sha256 | route B |
|---|---|---|
| afd.sys 10.0.26100.10248 | 054824089e83bbf0a44f06f7582a44c337ba854b173b8b0cab2f3f30993fcaa5 | run |
| ks.sys 10.0.26100.10248 | 355232e7d4a3f7f3bb1c0179f2f50b63befb06ff7037fe25c7cffab0b9169352 | run |
| ntfs.sys 10.0.26100.10248 | 26aea91cd4311a4a3d6c861d2f6ca96ec5dcc963e4371c81e1a10ff0d561243f | run |
| wof.sys 10.0.26100.10248 | c5c097dcafcadda947a7509fd1ee5bd35f5fab4b8dc88eba823eb3f1626e2608 | run |
| prjflt.sys 10.0.26100.6899 | 185bab380ff59a6ebad6551af33abfa4e00ab37049ac9515c686b6e0f88d0f27 | run |
| appid.sys 10.0.26100.10248 (negative) | 62ce5e953fea7bc9c838a8ee3180bfd45d5aeae6dd9d68618e94a36c3e054836 | run |
| mskssrv.sys 10.0.26100.10248 | e6dab38453ef471f26033468ff66a3fb2f2ee41abae24a2c6d1c4a8c8adcc29d | not run (no facts) |
| netio.sys 10.0.26100.10248 | 124f3d683bd481da0b14259242d29d26a253662b92465d5aad2ba56c48e9fc06 | not run (no facts) |
| storvsp.sys 10.0.26100.10248 | f5f0fec84fb771cfb32c8b49d3cdd5bd36eaff85a406b7758926854c33ea650c | not run (no facts) |
| passthruparser.sys 10.0.26100.1150 | 57cc7e6cbbcda83ed90cc485771c2b5ae9127d17c190b4555bbce0fb764cdad7 | not run (no facts) |
| afd.sys 10.0.22621.1028 | c57893dd8621eb79db5c6ff6ef7f5796919041e4c3a7bbafcb05560a29385fb8 | not run (no facts) |
| ks.sys 10.0.19041.4412 | 85064844ac85ffbbef98d4a0850a2b09d2e65e8f0d17885c7d532148c486a638 | not run (no facts) |
| mssecflt.sys (negative) | 7c0bfb062ee220279d0604580a6ac0054e93b9acbf28ce6ff669fd74116bc41b | not run (no facts) |
| AppVStrm.sys (negative) | 52372d49130dc30996f0e20502869ab8530548d1c1dad90e4c6024858cdc67c8 | not run (no facts) |
| MoUsoCoreWorker.exe (negative) | ff018baf1f367bd79ba26545f075e93da43091249fa531f1c8f0cf6b1a2b20cb | not run (no facts) |
| zam64.sys (no PDB) | 7cb594af6a3655daebc9fad9c8abf2417b00ba31dcd118707824e5316fc0cc21 | not run (no facts) |
| LineUpdater.exe (x86) | 3cebe751d22f2869018583ccd1aec4a9260f27ffac3fd082c58383aa7294ad8a | not run (no facts) |

Summaries (released / fixed / oracle): afd 20/1/20 | 19/1/19 | 20/2/10; ks 34/2/17 | 30/2/15 | 36/2/18;
ntfs 4/1/4 | 4/1/4 | 37/1/37; wof 1/1/1 | 1/1/1 | 0/1/0; prjflt 3/3/1 | 3/3/1 | 0/3/0; appid 0/0/1 | 0/0/1 | 0/0/1
(pairings / initiators / unguarded receivers). Oracle receiver gaps on wof, prjflt, afd are its rdx-only PIRP rule
(FLT_CALLBACK_DATA and afd's Irp-in-rcx reads are real reads); oracle-only receivers all lie in functions without facts HLIL.

### Scores (route B, 6 files; right / total)

| row kind | released | fixed |
|---|---|---|
| initiator | 8 / 8 | 8 / 8 |
| receiver (unguarded) | 38 / 44 | 38 / 41 |
| pairing (top tier; no row has direct = yes) | 53 / 62 = 85.5% | 53 / 57 = 93.0% |
| summary line (true counts) | 2 / 6 | 2 / 6 |
| **all rows** | **101 / 120 = 84.2%** | **101 / 112 = 90.2%** |

- Wrong receivers, both versions: ks DispatchCreate, afd AfdCreate, ntfs NtfsSetCcbAccessFlags (real SL_FORCE_ACCESS_CHECK
  tests through untyped stack-location pointers). Released only: ks KsQueryInformationFile, KsSetInformationFile,
  afd WskTdiEHReceive (pure `Irp->RequestorMode = ...` stores); the fixed emulation drops exactly these three and
  keeps every function that also reads the field (KsReadFile, KsWriteFile, KsStreamIo, KsSynchronousIoControlDevice).
- Required places: forced-access initiators 8 / 11 (missed: prjflt PrjfOpenFileHandler 0x1400262a1, PrjfCreateSymbolicLink
  0x14002d3bd, afd AfdCreateConnection 0x140004351; immediate Flags/Options that HLIL shows as a variable) plus true
  previous-mode readers with facts HLIL 41 / 41: 49 / 52 = 94.2% (both versions). Counting the 41 oracle readers in
  functions the facts did not decompile (ks 3, afd 3, ntfs 35): 49 / 93 = 52.7% (facts gap, not a plugin defect).
- Documented cases: fixed README (guards only typed / CurrentStackLocation-named / inline `*(Irp+0xb8)`; no such guard
  occurs here): readers 41 / 41 = 100%. Released README (any AND of the Flags byte): 41 / 44 = 93.2%.
- All 6 runs in both versions completed with truncated false and an empty warnings list; printed counts match the rows.
- Top 20 (file order): fixed = 19 afd rows (AfdQueryProviderInfo x every afd receiver) + 1 ks row; 19 / 20 rows are
  factually right (AfdCreate wrong), but they are one initiator crossed with handlers that pass RequestorMode to
  ObReferenceObjectByHandle / MmProbeAndLockPages (ordinary use). Distinct leads worth following: 1 / 20. xrefs to
  IoCreateFile* plus a text search for RequestorMode give the same list. FAIL in both versions
  (released: 18 / 20 rows right, same 1 / 20 leads).
- README / plugin.json (fixed): every checked sentence holds on these files (store rule, untyped-guard limit,
  Options-as-variable limit, plain cross-product, direct flag false agreeing with the oracle on all 40 shared pairs).
  Not verified: the Initiator clause "without also carrying OBJ_FORCE_ACCESS_CHECK" (the plugin does not resolve
  OBJECT_ATTRIBUTES, as its own Limitations say); "reported as warnings" for unreadable HLIL (route B cannot trigger it).

### Pass line, fixed version on set B

| criterion | result |
|---|---|
| >=95% right in the top tier | FAIL (53 / 57 = 93.0%) |
| >=85% right overall | PASS (101 / 112 = 90.2%) |
| >=85% required places | PASS (49 / 52 = 94.2%, facts-gap readers excluded) |
| >=80% documented cases | PASS (41 / 41) |
| no crash/hang/silent-cut/wrong-count | PASS (route B) |
| >=5 of top 20 worth following + beyond plain views | FAIL (1 / 20) |
| README / plugin.json sentences true | PASS on checked sentences (one clause not verified) |

The fixed version fails set B on 2 criteria. The released version fails on the top tier (85.5%), overall (84.2%) and the top 20.
Weak points from set A confirmed on held-out files: store-as-read (released, 3 functions; gone in fixed emulation),
untyped Flags guards missed (3 handlers, both), immediate Options shown as variables missed (3 initiators, both),
cross-product without reachability (both). Inlined KTHREAD.PreviousMode reads: not observed in any decompiled set B function.

Decision: candidate-for-withdrawal (the fix removes the store false positives and the README now states its limits,
but the pairing table adds nothing over xrefs plus a text search, and top-tier precision stays under 95%).

Not verified: bn_adapter in a real Binary Ninja (the fix itself is measured only by emulating its source); 11 set B
files without facts; OBJ_FORCE_ACCESS_CHECK on the 8 found initiators; warnings path for unreadable HLIL.

## Final record summary (2026-12-29)

Finalized from this record and the run, fix and decide outputs on disk. No new measurement was run for this summary; anything not on disk is marked not measured.

### Before numbers (set A, released version)
- In the sections above: "Scores (route B, 6 files; numerator/denominator)".

### After numbers, set A (fixed version)
- Not measured: no after-fix run on set A is on disk. Only the released version was measured on set A.

### After numbers, set B (released and fixed versions)
- In "Set B decision" above, subsections: "Route and method"; "Files"; "Scores (route B, 6 files; right / total)"; "Pass line, fixed version on set B".
- The decision (candidate-for-withdrawal) and its reasons are in the paragraph after "Pass line, fixed version on set B".

### Files used, with sha256
- Set A: "Files" (6 distinct sha256 values in the set A part).
- Set B: "Files" (17 distinct sha256 values in the set B part).

### Fixes applied
- Commit 8dd09b8 (2026-12-29) "Do not count stores to RequestorMode as previous-mode reads": 7 files changed, 78 insertions(+), 12 deletions(-). Files: README.md, ioctl_amm_pairing/bn_adapter.py, ioctl_amm_pairing/plugin.py, plugin.json, tests/fake_binaryninja/binaryninja/__init__.py, tests/test_adapter.py, tests/test_api_conformance.py. Local only, not pushed by this step. Named in the set B section as FIXED: yes.

### Not verified
- After-fix numbers on set A: not measured.
- 13 file-table rows above are marked not run (no facts for that file).
- The remaining unverified items are listed under "Not verified" in the set A part and in the last paragraph of "Set B decision".
