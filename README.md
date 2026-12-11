# MCP Trust Gate

MCP Trust Gate: finds MCP servers on Wellknown, test-runs them in BoxLite micro-VMs, scores their safety with proof, and requires a human yes before an agent connects. Built during Agent Stack 48.

## Smoke test

`scripts/boxlite_hello.py` starts a BoxLite micro-VM and runs one command in it.
BoxLite needs Linux with KVM (or macOS on Apple Silicon); the GitHub workflow
`.github/workflows/boxlite-smoke.yml` runs it on an `ubuntu-latest` runner.
