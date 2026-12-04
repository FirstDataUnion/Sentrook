# Wrong-scan report fixtures

Shared by both plugins' tests: for the same traffic log, `report` builds the same check, byte for byte.

- `traffic.jsonl`: a scored scan with a resolution, host versions, scanner metadata and suggested grants
  (`aaaa1b2c`); a failed scan from another host (`bbbb1b2c`); a bare scan with no PlanIR host (`cccc1b2c`).
  `PRIVATE-PATH-MARKER` is the home folder's user name: it must never reach a check.
  `PLANIR-BODY-MARKER-detail` and `PLANIR-BODY-MARKER-failure` are a reason's details and a failure's details,
  which a check never holds.
- `long.jsonl`: a scan with 79 long entities (`dddd1b2c`, cut to the first 40) and one with 120 long reason codes
  (`eeee1b2c`, cut to the first 40).
- `odd.jsonl`: a record the plugins never write, read with `last`: a request id with path characters, lone surrogates
  in the tool and an entity (shown as U+FFFD), and a mode that is not text. Its golden is `case-odd.txt`.
- `case-<id>.txt`: the check `report` shows and would send, with a trailing newline added.

Stripping itself (people, addresses, home folders, sensitive sentences, content) is tested on planted cases in
`integrations/fixtures/feedback/strip/`.
