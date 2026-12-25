# AGENTS.md — working agreement for `CLI_lab`

This repo is the Docker-based vulnerable-target range with HTTP access-log telemetry in a three-repo SOC platform. The SIEM lives in
`DaaneshB/SIEM`; the full process is `PROJECT_LOOP.md` there.

## Working loop (human in the loop)

- DB gives jobs. Jobs marked **RELEVANT** go through the full loop: plan →
  Agent 1 builds on a branch → Agent 2 reviews → Agent 3 reviews and tests in
  a scratch copy → fix, max 3 rounds.
- Ask clarifying questions before starting. Record answers in §Decisions.
- **Never credit the assistant anywhere.** No authorship trailers, no
  tool-generation footers, no assistant as git author or committer, no prose
  attributing the work to an AI. Commits use DB's identity. Exact patterns:
  `PROJECT_LOOP.md` §5 in the SIEM repo.
- **Ask DB for every commit message.** DB decides merges.
- Run the SIEM repo's guard before every push, in quick mode:
  `python ../SIEM/scripts/preflight.py --repo . --quick --email <yours> --name <yours>`.
  Quick mode deliberately: a full run would execute *this* repo's pytest
  without the kill switch set, which contradicts hard rule 1 below.

## Hard rules for this repo

1. **This sensor must never require the SIEM.** It runs with `soc_core`
   uninstalled and nothing listening on the ingest socket. The socket is the
   only way it sends; it never imports `soc_core`. `LABCTL_SIEM_EMIT=0`
   turns sending off. There are tests asserting this; they are not
   optional.
2. **`labctl/generated_signatures.py` is generated.** It is compiled from
   `rules/*.yml` in the SIEM repo via `soc-sigma compile`. Edit the Sigma
   rule and recompile; never hand-edit the generated file.
3. **labctl has no web interface.** The SIEM's dashboard shows its traffic.
4. The CLI stays `pyyaml`-only. Nothing may add a dependency to the base
   install.
5. These are intentionally vulnerable targets. Nothing may bind beyond
   localhost, and no target may be started by anything but an explicit
   `labctl up`.

## Safe data

Test fixtures only: the bundled traffic simulator, and RFC 5737 documentation
addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never a
real capture or real credentials.

## Commands

```bash
LABCTL_SIEM_EMIT=0 pytest
ruff check .
```

---

## Decisions

| Date | Decision | Who |
|---|---|---|
| 2026-12-09 | Adopt the Project Loop | DB |
| 2026-12-23 | Remove the C++ port: it published targets on every interface and nothing tested it in CI | DB |
| 2026-12-23 | Remove `up --expose`: it contradicted hard rule 5 | DB |
| 2026-12-23 | Remove labctl's own dashboard once the SIEM shows the same data (last step of the plan) | DB |
| 2026-12-23 | Contain targets with a network of their own; no recording relay for now | DB |
| 2026-12-23 | Targets run on demand, never around the clock | DB |
| 2026-12-24 | Send to the SIEM over the socket only; remove the `soc_core` import fallback | DB |
| 2026-12-24 | Delete `learning.md` and `SESSION_OVERVIEW.md`, which described the removed dashboard | DB |

## Progress log

### 2026-12-24
- Architecture pass: one place for errors, one stop path, `Docker` returns
  parsed reports, `telemetry` no longer sends. `status` and `down` work with a
  catalog that cannot be read.
- An attack request goes out in one piece, exactly as the tests check it.

### 2026-12-23
- `watch` finds a collector that starts late or restarts, and says when it is
  not sending. `status` and `down` see containers the catalog no longer names.
  `attack` uses the port docker reports. `logs` keeps stderr. CI added.
- Each target runs alone on a network with no route out, no masquerading, no
  working resolver and no raw sockets. `up` and `status` read that back from docker.
- `telemetry.classify` also searches the User-Agent and Referer headers.
- labctl's own dashboard removed, with Flask.

### 2026-12-09
- Process adopted. No code changes yet; improvements are task T2/T3.
