# Access-Mode-Mismatch Pairing

A Binary Ninja helper that hunts the Access-Mode-Mismatch (AMM) local privilege
escalation class in Windows kernel drivers: a standard-user request that a driver
turns into a SYSTEM-mode file operation because a forced-access-check file open and
an unguarded previous-mode dispatch branch live in the same reachable driver (the
CVE-2025-55680 class of I/O-manager logic bugs).

The analysis has two halves and one artifact:

- An **Initiator** is a call to `IoCreateFile`, `IoCreateFileEx`, `FltCreateFileEx2`
  or a related open routine whose observed flags force the open to be access-checked
  against the caller mode (`IO_FORCE_ACCESS_CHECK`, `0x01`) without also carrying
  `OBJ_FORCE_ACCESS_CHECK` (`0x400`).
- A **Receiver** is a function that reads the previous mode (`Irp->RequestorMode`
  or `ExGetPreviousMode()`) without co-testing `SL_FORCE_ACCESS_CHECK` (`0x01`) in
  the IRP stack location `Flags`. The in-tool collector does not verify that the
  function is a create or IOCTL dispatch handler or that the read feeds a branch.
- The **pairing table** cross-joins every reachable Initiator with every reachable
  unguarded Receiver and annotates the missing guard. A single Initiator or Receiver
  is only a primitive; the reachable pair is the chain.

## Installation

Install via the Extension Manager (`Plugins > Manage Extensions`), or clone this
repository into your user plugins folder (`Plugins > Open Plugin Folder...`).

## Usage

Open a driver and run:

- `Plugins > Access-Mode-Mismatch Pairing > Find Access-Mode-Mismatch Pairings` -
  walks every function's High Level IL, collects the forced-access-check opens, the
  previous-mode branches, the access-check guards and the call graph, computes the
  Initiator by Receiver pairing table, and shows it as a report (and logs a summary).
  The command runs as a cancellable background task.

The pure analysis core is independent of Binary Ninja and is also exposed as an
orchestrator tool (`ioctl_amm_pairing`) that runs on a `driver` analysis document a
caller supplies directly: a mapping with `call_sites`, `prev_mode_refs`, `guards`,
`call_graph` and `reachability`. With no `reachability` the core treats every
function as reachable and the pairing cap bounds the table.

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
  reported as warnings, and the result is marked partial. Precise reachability and dataflow are left to the caller
  that drives the core through the orchestrator with richer analysis data.
- Flag matching keys on the named WDK/NT header bits above. The caller supplies the
  flag integers it observed, so a driver that passes the forcing flag through a
  variable the collector cannot fold to a constant is not classified as an Initiator.
- Reachability without supplied edges is "every function"; the result then depends on
  the pairing cap, and the report marks the counts as lower bounds.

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
| `IOCTL_AMM_PAIRING_PERF` | Reserved opt-in for wall-clock timing assertions. The default suite asserts the analyzer's bounds functionally (bounded counts and lower-bound reporting) and runs no timing budget. |

## License

MIT, see [LICENSE](LICENSE).
