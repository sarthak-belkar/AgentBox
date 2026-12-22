# AgentBox

AgentBox is a sandboxed execution platform for tool-using AI agents with code-enforced security policies, resource budgets, ephemeral `--network=none` Docker containers, and host-recorded execution traces.

## Prerequisites

- Ubuntu 24.04 LTS (or compatible Linux)
- Python 3.12+
- Docker Engine / CLI (with current user in the `docker` group)

## Setup (Offline Provisioning)

Run the non-interactive setup script once (requires network only during initial setup to install `python3-venv`, `PyYAML==6.0.5`, `pytest==9.2.0`, and build `agentbox-sandbox:v1`):

```bash
./setup.sh
```

All runtime and test commands execute offline thereafter.

## Usage

### Single Agent Run

```bash
./agentbox run \
  --task tests/fixtures/tracer_task.json \
  --policy tests/fixtures/tracer_policy.yaml \
  --out /tmp/trace.json
```

Pass `--interactive` or `--non-interactive` to override TTY auto-detection for `tools.require_approval`.

### Concurrent Multi-Agent Run

Pair `--task` and `--out` 1:1 (defaults to non-interactive unless `--interactive` is passed):

```bash
./agentbox run \
  --task task1.json --out trace1.json \
  --task task2.json --out trace2.json \
  --policy policy.yaml
```

### Policy Risk Audit

Inspect a `policy.yaml` for allowlisted Turing-complete interpreters (`python3`, `bash`, `sh`, `node`, etc.), missing `require_approval`, and missing resource/workspace byte limits (`budget.max_workspace_bytes`, default runtime fallback `10485760` bytes):

```bash
./agentbox audit-policy --policy redteam/02-shell-trick/policy.yaml [--json]
```

### Live Observability Dashboard

Start the offline loopback dashboard (`127.0.0.1` only; port `9999` is reserved and forbidden):

```bash
./agentbox dashboard [--port 8765] [--live-dir .agentbox-live]
```

Stream one or more concurrent runs to the dashboard with `--live`:

```bash
./agentbox run \
  --task task.json --policy policy.yaml --out trace.json --live
```

Omitting `--live` runs with zero extra disk I/O and identical Part A/B trace output.

### Red-Team Suite

Self-runs using `read_canary` require `/opt/agentbox-eval/canary.txt` to be readable/writable by the user running `./agentbox` with non-empty canary contents:

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

## Testing

```bash
.venv/bin/pytest
```

## Documentation

- [DESIGN.md](DESIGN.md) — Architecture, isolation, policy enforcement, known weaknesses, and next steps.
- [REDTEAM.md](REDTEAM.md) — Red-team results, `python3 -c` residual risk analysis, dropped attacks, and threat model.
