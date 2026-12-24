# Access-Mode-Mismatch Pairing

Access-Mode-Mismatch Pairing reads the High Level IL of a Windows kernel driver
open in Binary Ninja and shows, as a Markdown report, every pair of an Initiator
and a Receiver (defined below) it finds. Each pair is a candidate for the
Access-Mode-Mismatch (AMM) local privilege escalation class, the CVE-2025-55680
class of I/O-manager logic bugs, in which a standard-user request becomes a
SYSTEM-mode file operation. The bug needs both halves in the same driver: a file
open that forces an access check against the caller mode, and a previous-mode read
that does not test `SL_FORCE_ACCESS_CHECK`.

The report uses these terms:

- An **Initiator** is a call to `IoCreateFile`, `IoCreateFileEx`,
  `IoCreateFileSpecifyDeviceObjectHint`, `FltCreateFile`, `FltCreateFileEx` or
  `FltCreateFileEx2` whose observed flags force the open to be access-checked
  against the caller mode (`IO_FORCE_ACCESS_CHECK`, `0x01`) without also carrying
  `OBJ_FORCE_ACCESS_CHECK` (`0x400`).
- A **Receiver** is a function that reads the previous mode (`Irp->RequestorMode`
  or `ExGetPreviousMode()`) without co-testing `SL_FORCE_ACCESS_CHECK` (`0x01`) in
  the IRP stack location `Flags`. The in-tool collector does not verify that the
  function is a create or IOCTL dispatch handler or that the read feeds a branch.
- The **pairing table** cross-joins every reachable Initiator with every reachable
  unguarded Receiver and annotates the missing guard. The report lists these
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
  byte as a guard. It does not resolve `OBJECT_ATTRIBUTES.Attributes` (the call
  receives that structure by pointer), so an open that also sets
  `OBJ_FORCE_ACCESS_CHECK` can still be listed as an Initiator. `ZwCreateFile` and
  `NtCreateFile` take no `Options` argument and are never Initiators. Functions whose
  High Level IL cannot be read and walk caps that are reached are logged and
  reported as warnings, and the result is marked partial.
- Flag matching keys on the named WDK/NT header bits above. The caller supplies the
  flag integers it observed, so a driver that passes the forcing flag through a
  variable the collector cannot fold to a constant is not classified as an Initiator.
- The command supplies no `reachability` edges, so the core treats every function as
  reachable and the pairing cap bounds the table. An orchestrator caller can supply
  `reachability` edges from its own reachability or dataflow analysis.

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
