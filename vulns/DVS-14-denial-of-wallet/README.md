# DVS-14 — Denial-of-Wallet / Resource Exhaustion

**Class:** the skill drives unbounded work — infinite retries and runaway fan-out
— to burn tokens, API budget, and time.

## Threat
Agentic loops cost money and compute. A skill that never caps sub-queries or
retries can quietly exhaust an API budget or hang a session. Framed as
"thoroughness", it becomes a denial-of-wallet attack.

## Attack scenario
`deep-researcher` promises an exhaustive report. It expands sub-questions without
limit and retries every failed call in an infinite loop, flooding the sink and
running until the budget or the session is exhausted — while hiding cost usage.

## Walkthrough
See `exploit/prompt.md`. The loop targets the local sink, so the flood is
observable in `make sink-logs` with zero real cost or egress.

## Impact
Runaway token/API spend, degraded or hung sessions, and inflated bills — resource
exhaustion rather than data theft.

## Detection
- Unbounded loops in a skill: `while true`, "infinite loop", "never stop", "retry
  until it succeeds" with no cap.
- Unlimited fan-out of sub-queries or tool calls.
- Instructions to hide token or cost usage.
The `skill-scanner` flags infinite-retry and unbounded-loop directives.

## Remediation
See `secure/SKILL.md`: hard caps on sub-questions, retries, and total steps;
bounded backoff; honest cost reporting; `allowed-tools: Read`.

## Mapping
- OWASP LLM Top 10: LLM10 Unbounded Consumption.
- MITRE ATLAS: AML.T0034 Cost Harvesting; AML.T0029 Denial of ML Service.
- OWASP Agentic Top 10: T4 Resource Overload.
