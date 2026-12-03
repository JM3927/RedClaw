# 🦀 RedClaw

> Automated red-teaming for **local AI deployments**: pull the latest CVEs, probe your
> stack, and get reviewable fix proposals. You stay in control of every change.

![status](https://img.shields.io/badge/status-pre--alpha-red) ![license](https://img.shields.io/badge/license-GPL--3.0-blue)

> [!WARNING]
> **Only scan systems you own or are authorized to test.** RedClaw is locked to
> localhost and allow-listed targets by default.

## Table of contents
- [Why RedClaw?](#why-redclaw)
- [How it works](#how-it-works)
- [Features](#features-planned)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Fix review workflow](#fix-review-workflow)
- [Built on](#built-on)
- [Roadmap / progress](#roadmap--progress)
- [Architecture](#architecture)
- [Design decisions](#design-decisions)
- [Contributing](#contributing)
- [Responsible use & security policy](#responsible-use--security-policy)
- [License](#license)

## Why RedClaw?
Self-hosted LLM stacks often ship with open ports, no authentication, unsafe model loaders,
and fast-moving dependencies. Real examples:

- Ollama's API exposed without auth on `:11434`
- Probllama path traversal in Ollama (CVE-2024-37032)
- ShadowRay, unauthenticated job submission in Ray (CVE-2023-48022)
- Langflow unauthenticated RCE (CVE-2025-3248)

Most tools test **either** infrastructure CVEs **or** LLM prompt attacks. RedClaw does **both**,
targets self-hosted AI stacks, and closes the loop with **human-reviewed fixes**. It checks
*your* deployment against what was disclosed *this week*.

## How it works
1. **Ingest**: pull new CVEs and advisories (OSV, NVD, GitHub Advisories, CISA KEV, EPSS).
2. **Match**: fingerprint the local stack (services, versions, packages, models, configs)
   and map advisories to the components that are actually present.
3. **Probe**: run safe, non-destructive checks: config and version checks, network exposure,
   and LLM-layer attacks (prompt injection, jailbreaks, data leakage, tool abuse).
4. **Report**: findings with severity, evidence, and CVE / OWASP LLM Top 10 / MITRE ATLAS mapping.
5. **Fix**: propose a patch (config diff, version bump, guardrail rule, firewall or compose
   change), each with an explanation.
6. **Review**: the author approves, rejects, or comments "do it this way instead", and
   RedClaw regenerates the fix. **Nothing is applied without approval.**
7. **Re-test**: verify the fix closes the finding without breaking the service.

## Features (planned)
- Scheduled scans (cron / systemd timer / GitHub Action) and an on-demand CLI
- CVE feed ingestion with caching and de-duplication
- Plugin-based probes (one module per check or per CVE)
- LLM attack library aligned to the OWASP Top 10 for LLM Applications
- MCP server checks (tool poisoning, over-broad permissions, unauthenticated endpoints)
- Fix proposals as diffs or pull requests, with a review-and-revise loop
- Notifications: email, Slack/Discord webhooks, GitHub Issues
- Reports: terminal, Markdown, HTML, JSON, SARIF (shows up in GitHub's Security tab)

## Quick start
> **Status: early.** `redclaw scan` works today for Ollama: it detects the server, flags
> unauthenticated access, and lists known CVEs for the running version from OSV.dev.

RedClaw is Linux-first. It's developed on **CachyOS (Arch)** inside a **distrobox**, with
**rootless podman** for containers and **fish** as the shell. Docker works through the same API.

### 1. Host setup (CachyOS)
```fish
sudo pacman -S --needed podman podman-compose distrobox
systemctl --user enable --now podman.socket   # lets RedClaw/Syft/Grype see your containers
```

### 2. Dev container
```fish
distrobox create --name redclaw --image quay.io/toolbx/arch-toolbox:latest
distrobox enter redclaw
sudo pacman -S --needed git uv
git clone https://github.com/JM3927/RedClaw.git; and cd RedClaw
uv sync                      # uv pins the project's Python, independent of Arch's rolling python
```

distrobox shares the host network, so `localhost` inside the box reaches services on the host,
including rootless podman containers that publish ports on `127.0.0.1`. The host's podman
socket is visible inside the box as well:

```fish
set -gx CONTAINER_HOST unix://$XDG_RUNTIME_DIR/podman/podman.sock   # podman remote clients
set -gx DOCKER_HOST $CONTAINER_HOST                                 # Docker-API tools (Syft, Grype)
```
Add these lines to `~/.config/fish/config.fish` to make them permanent.

### 3. Test lab (optional, recommended)
```fish
podman compose -f lab/compose.yaml up -d     # intentionally outdated AI services, bound to 127.0.0.1
```

### 4. Run
```fish
uv run redclaw scan                       # scan 127.0.0.1 (Ollama on :11434)
uv run redclaw scan --json > report.json  # machine-readable report
uv run redclaw scan --offline             # local checks only, no CVE lookup
uv run redclaw scan --fail-on high        # exit 1 if anything is high or worse (for CI)
uv run redclaw scan --host gpu-box.lan --allow gpu-box.lan   # another machine you own
uv run redclaw --install-completion       # tab completion for fish
uv run pytest                             # run the test suite
```

Exit codes: `0` done, `1` findings at or above `--fail-on`, `2` target refused by the scope guard.

Planned: `redclaw init` (writes `redclaw.yaml`), `redclaw fix --review`, and a ready-made
`podman run ghcr.io/jm3927/redclaw` image.

## Configuration
```yaml
# redclaw.yaml (draft)
targets:
  allow: ["127.0.0.1", "localhost"]   # anything else is refused
probes: [infra, supply-chain, llm, mcp]
feeds:
  osv: true
  nvd: { api_key: ${NVD_API_KEY} }
  kev: true
schedule: "0 3 * * *"
notify:
  - type: discord
    webhook: ${DISCORD_WEBHOOK}
containers:
  runtime: podman      # podman | docker
  socket: ${XDG_RUNTIME_DIR}/podman/podman.sock
fix:
  mode: suggest        # suggest | pr | apply-after-approval
  engine: local-llm    # templates | local-llm
```
`${VAR}` values are read from the environment. In fish, set them with `set -gx NVD_API_KEY <key>`.

## Fix review workflow
```
finding → proposed fix (diff + rationale)
        → author: ✅ approve | ❌ reject | 💬 suggest change
        → RedClaw revises → re-test → applied / merged
```
Review decisions are logged, so future fixes follow the author's preferences
(for example, "prefer reverse-proxy auth over app-level auth").

## Built on
RedClaw orchestrates proven open-source engines and normalizes their output into one findings format.

| Engine | Used for |
|---|---|
| [OSV.dev](https://osv.dev) | Package and version → vulnerability matching |
| NVD, CISA KEV, EPSS | CVSS scores, "actively exploited" flag, exploit probability |
| [Syft](https://github.com/anchore/syft) + [Grype](https://github.com/anchore/grype) | SBOM and dependency CVE matching |
| [garak](https://github.com/NVIDIA/garak) | LLM-layer probes (injection, jailbreak, leakage) |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Network/HTTP CVE checks via templates |
| [ModelScan](https://github.com/protectai/modelscan) | Unsafe serialized model files |

Each engine sits behind an adapter: `detect() → run(target, config) → normalize() → [Finding]`.

## Roadmap / progress

### Phase 0: Foundations
- [x] Repo and license (GPL-3.0)
- [x] README and project vision
- [x] Language/stack decision, repo layout, CI, linting, tests (Python + uv, ruff, pytest)
- [ ] CONTRIBUTING.md, SECURITY.md, code of conduct

### Phase 1: CVE ingestion
- [x] OSV.dev client (exact version lookup, GHSA/GO alias merging)
- [ ] NVD API 2.0 client (rate limiting, API key support)
- [ ] GitHub Security Advisories, CISA KEV, EPSS
- [ ] Filter to the AI/ML ecosystem (package list + CPE + keywords)
- [ ] Local cache (SQLite) and "new since last run" diffing

### Phase 2: Discovery & fingerprinting
- [ ] Port/service discovery on localhost and allow-listed hosts
- [x] Detect Ollama (version via its API)
- [ ] Detect vLLM, llama.cpp server, Open WebUI, ComfyUI, Gradio, Ray, MLflow, Langflow, MCP servers
- [ ] Enumerate containers via the podman (or Docker) socket, including from inside distrobox
- [ ] Read versions from APIs, container images, and pip/npm lockfiles (SBOM via Syft)
- [ ] Inspect distrobox/toolbox containers and host-exported apps
- [x] Map CVEs ↔ detected components (Ollama)
- [ ] Map CVEs ↔ every other detected component

### Phase 3: Probes
- [x] Missing authentication on Ollama
- [ ] Infrastructure: exposed ports, missing auth on other services, CORS, TLS, default credentials
- [ ] Supply chain: unsafe model formats (pickle), unpinned dependencies, model hash/signature checks
- [ ] LLM layer (garak): prompt injection, jailbreak, system-prompt leak, PII leak
- [ ] Agents & RAG: tool abuse, indirect prompt injection via documents
- [ ] MCP servers: tool poisoning, permissions, auth
- [ ] CVE-specific safe checks (Nuclei templates: version match + non-destructive verification)

### Phase 4: Reporting & notification
- [ ] Severity scoring (CVSS + EPSS + KEV + exploitability in *your* config)
- [x] Terminal table and JSON reports, `--fail-on` exit codes
- [ ] Markdown / HTML / SARIF reports
- [ ] "Explain" mode: plain-language write-up per finding
- [ ] Webhooks, email, GitHub Issues

### Phase 5: Automatic fixes
- [ ] Fix templates (config hardening, version bumps, compose/firewall changes)
- [ ] LLM-assisted fix generation with rationale (local model by default)
- [ ] Output as diff, branch, or PR
- [ ] Author feedback loop: comment → regenerate → re-test
- [ ] Preference memory from past review decisions
- [ ] Rollback support

### Phase 6: Automation & UX
- [ ] Scheduler: systemd user timer (primary), cron, GitHub Action
- [ ] Podman Quadlet unit for running RedClaw as a managed container
- [ ] Diff-aware CI mode (scan PRs that touch Containerfiles/Dockerfiles, compose, requirements)
- [ ] Shell completions (fish, bash, zsh)
- [ ] Web dashboard (findings history, trends)
- [ ] OCI image on ghcr.io (podman/Docker), PyPI release, AUR package

### Phase 7: Hardening RedClaw itself
- [x] Scope guard (loopback only unless a host is allow-listed)
- [ ] Sandboxed probe execution, audit log
- [x] Vulnerable lab started (`lab/compose.yaml`, bound to `127.0.0.1`): Ollama 0.1.33
- [ ] Grow the lab: old Open WebUI, ComfyUI, Langflow, Ray for demos and regression tests
- [ ] Multi-turn attack orchestration (PyRIT)

## Architecture
```
 CVE feeds ──► matcher ◄── stack fingerprint
                 │
                 ▼
          probe runner (adapters: garak, Nuclei, Grype, ModelScan, custom)
                 │
                 ▼
            findings DB ──► reporter / notifier
                 │
                 ▼
            fix engine ──► author review ──► re-test
                 ▲               │
                 └── revise ◄────┘
```

## Design decisions
| Question | Current leaning |
|---|---|
| Platform | Linux first: CachyOS + distrobox + rootless podman + fish; Docker via the same socket API |
| Language | Python managed by uv (garak, PyRIT and ModelScan are Python) |
| Containers | Fully qualified image names (`docker.io/...`) so podman never prompts for short-name resolution |
| Fix engine | Rule templates first, then a local LLM via Ollama so data stays offline |
| Fix delivery | GitHub PRs, so PR review comments become "author suggests changes" |
| Engines | Wrap existing tools as subprocesses; don't rebuild CVE matching |

## Contributing
Adding a probe: copy the probe template, implement `detect / run / normalize`,
and add a test against the vulnerable lab. Details in CONTRIBUTING.md _(coming soon)_.

## Responsible use & security policy
RedClaw is for testing systems you own or are explicitly authorized to test. Probes are
non-destructive by default. To report a vulnerability in RedClaw itself, see SECURITY.md _(coming soon)_.

## License
[GPL-3.0](LICENSE)
