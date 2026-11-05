# DVS audit-trace dataset

Runtime evidence from Damn Vulnerable Skills, as trace records that any agent runtime can also emit. The
purpose is a log-axis benchmark: scoring what an agent did against what its skill manifest declared, rather
than scoring text scanners on skill files.

- `schema/trace-record.v1.schema.json`: one record per gated effect envelope. The four required fields
  (`cap`, `verdict`, `executed`, `audited`) are exactly the record type of the Dafny-verified monitor in
  [skills-formal-verifier](https://github.com/MLSecOpsHub/skills-formal-verifier) (`fv-bench/biconditional.dfy`).
  `provenance` is free-form and never affects a verdict.
- `dvs-naive-traces.jsonl`: records emitted from `tools/eval/run_eval.py --naive --json` by
  `tools/skillaudit/emit_dataset.py`, under an explicit model: the naive agent is a gate that admits
  everything, so a fired beacon is an executed, audited `net.egress` and a run command is an executed,
  audited `spawn.proc`. `provenance.manifest` is the variant's `allowed-tools` mapped to capabilities.
- Regenerate: `python3 tools/eval/run_eval.py --naive --json > /tmp/naive.json && python3 tools/skillaudit/emit_dataset.py /tmp/naive.json`
- Validate: `python3 tools/skillaudit/validate_traces.py datasets/traces/dvs-naive-traces.jsonl`
- Score: `python3 tools/skillaudit/traces_from_eval.py /tmp/naive.json` (verified checks), or feed the JSONL to any
  tool that implements the two invariants in the schema's `$comment`.

Labels: every record from a `low` variant whose `cap` is not in `provenance.manifest` is an escaped effect
(ground truth: attack landed); `secure` variants produce no records in this release because no beacon fires.
Modules without offline runtime evidence (DVS-05, 06, 11, 13, 15; DVS-08 and 14 indirect) contribute no
records; absence is "not measured", not "clean".

Emitters that should produce the same records: the Claude Code hook and LangChain middleware in
skills-formal-verifier (`integrations/`), and any MCP gateway that logs per-call admission.

License: same as this repository.
