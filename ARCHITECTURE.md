# NOVA-OS — Self-Healing, Zero-Interaction AI Operating System

Simulated architecture. Linux-kernel-based, LLM-native control plane.

## Design Goal

ZERO user interaction. OS observes itself, reasons, acts, verifies, rolls back.

```
┌─────────────────────────────────────────────────────────┐
│                    USER SPACE (minimal)                 │
│   apps · agent marketplace · declarative intent store   │
├─────────────────────────────────────────────────────────┤
│                AI CONTROL PLANE (ring 0-adjacent)       │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌───────────┐   │
│  │ Sentinel │ │  Reason  │ │  Planner │ │ Executor  │   │
│  │ (log/evt │ │ (LLM     │ │ (repair  │ │ (sandboxed│   │
│  │  ingest) │ │  core)   │ │  plans)  │ │  actor)   │   │
│  └──────────┘ └──────────┘ └──────────┘ └───────────┘   │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌───────────┐   │
│  │  Policy  │ │  Memory  │ │ Verifier │ │  Ledger   │   │
│  │ (guard)  │ │ (RAG/kv) │ │ (post-op │ │ (audit    │   │
│  │          │ │          │ │  check)  │ │  trail)   │   │
│  └──────────┘ └──────────┘ └──────────┘ └───────────┘   │
├─────────────────────────────────────────────────────────┤
│              LINUX KERNEL (stock, +NOVA eBPF hooks)     │
│  udev events · kmsg · perf · eBPF tracepoints · netlink │
├─────────────────────────────────────────────────────────┤
│                      HARDWARE                           │
└─────────────────────────────────────────────────────────┘
```

## Layers

1. **Linux kernel (stock)** — not forked. NOVA adds eBPF probes at tracepoints
   (`sched:sched_process_exit`, `block:blk_update_request`, `driver:probe`,
   `dev:dev_uevent`). Kernel stays upgradable; AI layer is out-of-tree.

2. **Sensing layer (Sentinel)** — subscribes to udev/kmsg/journald/eBPF ring
   buffers. Normalizes everything into typed `Events`. Runs anomaly detector
   (cheap stats model) before waking the LLM — LLM is expensive, don't wake it
   for noise.

3. **Reasoning core (LLM)** — resident model (7-13B quantized, on-device NPU/GPU)
   + optional cloud burst. Reads event context, retrieves past incidents from
   memory (RAG over incident ledger), emits structured JSON plans.

4. **Planner** — repair plan = ordered `Action` list. Every action must declare
   `precondition`, `effect`, `rollback`, `risk`, `reversible`.

5. **Policy engine** — the only "user" input is a one-time constitutional config
   (YAML): allowed actions, blast-radius caps, blackout windows. Policy is
   deterministic code, NOT LLM. LLM proposes; policy decides.

6. **Executor** — runs actions in sandbox: btrfs snapshot before mutating ops,
   systemd-run with timeouts/seccomp, network ops via signed package manager.
   Never raw `rm -rf` from LLM output.

7. **Verifier** — after every repair, re-checks original fault signal. Pass →
   commit snapshot, append ledger. Fail → rollback snapshot, escalate plan
   (max 2 retries), then hibernate-to-report (last resort: writes
   `/var/log/nova/NEED_HUMAN.md`, still no interactive prompt).

8. **Memory/Ledger** — append-only incident DB. Each incident: symptom, root
   cause, plan, outcome, cost. Feeds RAG so repeat faults skip the LLM
   (case-based replay = sub-second healing).

## Key Mechanisms

### Device hotplug → auto-driver
```
udev ADD event → HAL matches PCI/USB ID against driver registry
  → registry hit: install signed driver (kernel module or firmware), probe
  → registry miss: LLM searches package repos + vendor git, ranks candidates
    by (kernel version compat, signature status, upstream health)
  → installs top candidate → verifier checks dmesg clean + device operational
  → fail: tries next candidate (max 3), else blacklists + reports
```

### System error → self-repair
```
journald/eBPF anomaly → Sentinel scores severity → above threshold: wake LLM
  → LLM gets: log slice, recent changes (package/txn ledger), service state
  → plan: e.g. {restart svc, pin config version, rollback package, fsck, ...}
  → policy check → snapshot → execute → verify → commit or rollback
```

### Safety rails (zero-interaction ≠ zero-safety)
- All LLM output schema-validated; unknown action types rejected.
- Two-phase: propose → dry-run diff → execute.
- Irreversible actions (partition resize, firmware flash) require policy
  pre-authorization or are refused.
- Rate limiter: max N mutations/hour; flapping detector suppresses loops.
- Snapshots on btrfs/overlayfs; A/B root for kernel/driver updates.

### Security self-healing (CVE-correlated response)
```
security log line (brute force, SYN flood, exploit symptom)
  → Sentinel SECURITY_PATTERNS → security_alert incident (input sanitized:
    prompt-injection payloads redacted before the model ever sees them)
  → CVE correlator: symptoms + software inventory → candidate CVEs
    (real system: OSV / cvelistV5 / CISA KEV retrieval, EPSS-prioritized)
  → model proposes intent only; concrete args are bound by the OS from
    verified sources — IPs from the triggering log record, patch targets
    from the feed. Model free text can never name a victim or target.
  → policy: security kinds (block_ip, patch_package) face a stricter
    confidence bar (0.65) + snapshot-first execution
  → nothing safe approved → alert_user escalation (graduated autonomy),
    never a blind guess
```

### Security of the healing loop itself
- Log lines are attacker-controlled input: sanitized before the model,
  and the policy allow-list makes dangerous kinds unrepresentable.
- Memory poisoning: a planted case replaying a non-allowlisted action is
  still rejected by policy on the replay path.
- Security diagnosis reasons over the current event + CVE data only, not
  the rolling dmesg window — one attack cannot contaminate the next
  incident's diagnosis.

## Simulated Components (this repo)

| Module | Stands in for |
|---|---|
| `nova_os/kernel.py` | event bus + eBPF-style tracepoints |
| `nova_os/hal.py` | udev, device registry, nftables firewall |
| `nova_os/drivers.py` | driver registry + resolver |
| `nova_os/logs.py` | journald/kmsg sentinel + sanitizer |
| `nova_os/cve.py` | CVE feed retrieval (OSV/KEV/EPSS stand-in) |
| `nova_os/model.py` | LLM stub (deterministic pattern→plan) |
| `nova_os/planner.py` | plan schema validation |
| `nova_os/policy.py` | constitutional guard |
| `nova_os/executor.py` | snapshot/execute/rollback |
| `nova_os/memory.py` | incident ledger + case-based replay |
| `nova_os/os.py` | NOVAKernel — wires it all |

Run: `uv run python examples/demo.py`
