# Access-Mode-Mismatch Pairing

Access-Mode-Mismatch Pairing reads the High Level IL of a Windows kernel driver
open in Binary Ninja and lists, as a Markdown report, the Initiators and Receivers
(defined below) it finds and every pair of the two. It is an inventory for
reviewing the Access-Mode-Mismatch (AMM) class of I/O-manager logic bugs (the class
of CVE-2025-55680), which needs both halves in the same driver: a file open that
forces an access check against the caller mode, and a previous-mode read that does
not test `SL_FORCE_ACCESS_CHECK`. A pair means only that both halves occur in the
same driver. The tool does not show a path from one to the other, does not decide
whether a previous-mode read is a trust decision, does not detect CVE-2025-55680
and does not prove that a bug exists; each row needs manual review.

The report uses these terms:

- An **Initiator** is a call to `IoCreateFile`, `IoCreateFileEx`,
  `IoCreateFileSpecifyDeviceObjectHint`, `FltCreateFile`, `FltCreateFileEx` or
  `FltCreateFileEx2` whose observed flags force the open to be access-checked
  against the caller mode (`IO_FORCE_ACCESS_CHECK`, `0x01`) without also carrying
  `OBJ_FORCE_ACCESS_CHECK` (`0x400`).
- A **Receiver** is a function in which the in-tool collector sees a previous-mode
  read (a call to `ExGetPreviousMode()` or a related routine, or an HLIL field or
  variable whose name contains `RequestorMode` or `PreviousMode`, other than the
  destination of a store) and no co-test of `SL_FORCE_ACCESS_CHECK` (`0x01`) in the
  IRP stack location `Flags` that it recognizes (see Limitations). The collector
  does not verify that the function is a create or IOCTL dispatch handler or that
  the read feeds a branch.
- The **pairing table** cross-joins every reachable Initiator with every reachable
  unguarded Receiver and annotates the missing guard. The command supplies no
  reachability, so there every function counts as reachable and the table is the
  plain cross-product of all Initiators and all unguarded Receivers. The report lists these
  candidate pairings first, each marked with whether a direct call path connects
  the two, then every Initiator, then every Receiver marked guarded or unguarded.

## Installation

Install via the Extension Manager (`Plugins > Manage Extensions`), or clone this
repository into your user plugins folder (`Plugins > Open Plugin Folder...`).

## Usage

Open a driver and run:

- `Plugins > Access-Mode-Mismatch Pairing > Find Access-Mode-Mismatch Pairings` -
  walks every function's High Level IL, collects the forced-access-check opens, the
  previous-mode reads, the access-check guards and the call graph, computes the
  Initiator by Receiver pairing table, and shows it as a report (and logs a summary).
  The command runs as a cancellable background task.

The analysis core does not import Binary Ninja.
[bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp) runs it
through its `ioctl_amm_pairing` adapter as the `ioctl-amm-pairing.find_pairings`
tool, on a `driver` analysis document that a caller supplies: a mapping with
`call_sites`, `prev_mode_refs`, `guards`, `call_graph` and `reachability`.

## Settings

Under `Settings > Access-Mode-Mismatch Pairing`:

- `ioctl_amm_pairing.showReport` (**Show Report**) - show the Markdown pairing report
  after the command runs. When off, the report is only written to the log.
- `ioctl_amm_pairing.maxPairings` (**Maximum Pairings**) - upper bound on the number
  of Initiator by Receiver pairings computed. When reached, the report shows the
  counts as lower bounds (at least N).

## Limitations

- The in-tool collection from High Level IL is a best-effort heuristic: it resolves
  call targets by symbol or address, reads the constant `Options` argument by its
  position in the WDK prototype, recognizes previous-mode reads by callee name or
  token text, and treats an `AND` or `TEST_BIT` of the `IO_STACK_LOCATION` `Flags`
  byte as a guard only when the stack location is typed `IO_STACK_LOCATION`, is a
  variable named like `CurrentStackLocation`, or is the inline `*(Irp + 0xb8)`.
  A test through an untyped variable that holds the stack location (for example
  `r15 = *(rcx + 0xb8)` and later `*(r15 + 2) & 1`) is not recognized, so a
  create handler that does test `SL_FORCE_ACCESS_CHECK` can be listed as an
  unguarded Receiver. A previous-mode read that HLIL shows only as an inlined
  thread offset (such as `*(*(gsbase + 0x188) + 0x232)`) is not recognized. On
  real drivers, a function that builds its own IRP and stores `RequestorMode` is
  not counted, but any read of the field is, so IRP-building helpers that also
  read it still appear. It does not resolve `OBJECT_ATTRIBUTES.Attributes` (the call
  receives that structure by pointer), so an open that also sets
  `OBJ_FORCE_ACCESS_CHECK` can still be listed as an Initiator. `ZwCreateFile` and
  `NtCreateFile` take no `Options` argument and are never Initiators. Functions whose
  High Level IL cannot be read and walk caps that are reached are logged and
  reported as warnings, and the result is marked partial. When any cap or warning
  marks the result partial (for example one call-graph name longer than 512
  characters), every count in the summary is printed as a lower bound, including
  counts that were not cut, so "at least 0" can appear.
- Flag matching keys on the named WDK/NT header bits above. The collector reads
  `Options` only when High Level IL shows a constant at the call. Binary Ninja
  often shows a stack-passed argument as a variable even when the instruction
  bytes store an immediate (for example `0x101`), and such a call is not
  classified as an Initiator, so real forced-access-check opens can be missed.
- The command supplies no `reachability` edges, so the core treats every function as
  reachable and the pairing cap bounds the table. An orchestrator caller can supply
  `reachability` edges from its own reachability or dataflow analysis.
- Measured on real x64 Windows drivers: in the one driver run through the in-tool
  command in Binary Ninja (luafv.sys), every row it printed was right, but it found 6
  of the 11 forced-access-check opens (the missed ones pass `Options` as a variable,
  see above), and the pairing table showed no lead beyond what cross-references to
  the file-open routines plus a text search for `RequestorMode` show. Other drivers
  were measured only through an emulation of the collector on decompiler text.
  Non-x64 drivers were not tested.

## Prior art

- [NtObjectManager and the sandbox attack surface analysis tools](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  by James Forshaw (Google Project Zero). His research named the
  `RequestorMode` versus `SL_FORCE_ACCESS_CHECK` kernel logic bug class that this
  analyzer searches for. Those tools inspect a live system's object and access
  surface; this analyzer works statically on a driver and pairs the two halves.
- [DriverBuddyReloaded](https://github.com/VoidSec/DriverBuddyReloaded) by VoidSec,
  an IDA Pro tool that enumerates Windows driver IOCTL dispatch and decodes control
  codes. Dispatch enumeration lists handlers; this analyzer instead computes the
  reachable Initiator by Receiver cross-product across the whole driver.

No code from these projects is used; this implementation follows the public WDK and
NT header documentation for the flags named above and Microsoft's own guidance that
a create handler must test `SL_FORCE_ACCESS_CHECK` and not `RequestorMode` alone.
This project is not affiliated with or endorsed by Google, Project Zero, VoidSec or
Microsoft. See each linked project for its own license.

## Development

Run what CI runs, under each of Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

Core line and branch coverage must stay at or above 90 percent (`fail_under = 90`).

Opt-in environment variables (the default suite needs none):

| Variable | Effect |
| --- | --- |
| `IOCTL_AMM_PAIRING_BN_API` | Path to an installed Binary Ninja `python` directory; the API conformance test then compares the fake against it instead of skipping. |
| `IOCTL_AMM_PAIRING_PERF` | Gates wall-clock timing assertions. No test in this release has one; `tests/test_engineering_rules.py` requires any timing assertion to check this variable. |

## License

MIT, see [LICENSE](LICENSE).
