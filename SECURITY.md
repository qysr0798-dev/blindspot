# Security policy

BLINDSPOT is a research prototype that accompanies the paper
"BLINDSPOT: Evidence-Gated Repair of Sigma Detection Rules with Hidden-Test Validation in an Instrumented Range".
It is not hardened for production use.

- The demo lab password (`BlindspotLab1!`) and the weak accounts inside `range/` are intentional: they belong to an
  isolated test range with no route to the outside. Never expose the range or the demo lab to a network you do not control.
- LLM API keys entered in the UI are stored in the tenant database. Use a secret manager in production.

## Reporting a vulnerability
Please report security issues privately to the author, Mohammed Qaisar Fadel, through GitHub's
"Report a vulnerability" button on this repository (Security tab), not in a public issue.
