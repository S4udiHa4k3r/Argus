# Security Policy

## Intended use

ARGUS is **defensive** software: an endpoint detection and response agent for
monitoring systems you own or are explicitly authorized to defend (your own
hosts, a lab, a fleet you administer). Do not deploy it on systems you do not
have permission to monitor.

## Reporting a vulnerability

Found a security issue in ARGUS itself (for example, a way to crash or evade the
agent)? Please open an issue in this repository with enough detail to reproduce
it, or mark it clearly if it should be handled privately first. We aim to
respond within a few days.

## Scope notes

- The `/proc` collector reads process metadata only; it does not modify the
  system.
- Response actions (process termination, host isolation) are on the roadmap and
  will be opt-in and clearly gated.
