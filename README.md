# VIM — Vulnerability Inheritance Map

**Mapping vulnerability lineage across the software supply chain**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/abduljaleel/vim/badge)](https://securityscorecards.dev/viewer/?uri=github.com/abduljaleel/vim)

VIM is an open-source project to map how vulnerabilities propagate across forks, vendored dependencies, and compiled binaries. Today it is a pre-alpha command-line prototype: given a vulnerability and a directory of source code, it finds identical and similar copies of the vulnerable file.

## The Problem

AI-driven vulnerability discovery (e.g., [Claude Mythos Preview](https://anthropic.com/glasswing)) has made finding bugs cheap. The bottleneck is now **tracking where vulnerable code actually lives**.

No existing tool answers: *"Given a vulnerability in project X, which forks, vendored copies, and compiled binaries are also affected?"*

- **CVE/NVD** treats each fork as a separate product with no inheritance
- **Package-level SCA** (Snyk, Black Duck, etc.) misses vendored and copied code
- **59.3%** of vulnerable copied files propagate through manual copying invisible to package managers
- **17%** of components enter codebases outside package managers

## What VIM Does

```
Discovery (Mythos, OSS-Fuzz, CodeQL)
    | finds vulnerability in upstream code
VIM (Vulnerability Inheritance Map)
    | traces all downstream forks, copies, binaries
GUAC + OSV + deps.dev
    | maps affected artifacts and versions
```

VIM aims to be the **lineage layer** between discovery and remediation.

**Works today** (`vim-cli`, on local files):

- **File identity**: computes a SWHID, a TLSH fingerprint and an optional pURL for any file
- **Exact copies**: finds every byte-identical copy of a vulnerable file in a directory tree
- **Similar copies**: finds modified copies by TLSH distance, for a person to review
- **Report ingestion**: reads a JSON report of findings and shows each one's blast radius

**Limits to know about:**

- Whole files are compared, so a vulnerable function pasted into a larger file is not found
- A similar copy may or may not contain the fix; VIM does not tell you which
- Very small or repetitive files can only be matched exactly; the output says when this happens
- The graph lives in memory and is rebuilt on every run

**Planned, not built yet:**

- **Fork genealogy**: tracking how code propagates across repository boundaries
- **Binary provenance**: connecting compiled artifacts back to source origins
- **Patch propagation monitoring**: tracking which downstream forks have applied fixes
- **Integrations**: GUAC, OSV.dev, deps.dev, Software Heritage, World of Code and CISA KEV

## Architecture

VIM uses a **trilateral identity resolution** system:

| Layer | Technology | Purpose |
|-------|-----------|---------|
| Extrinsic identity | pURL (ECMA-427) | Package-level identification |
| Intrinsic identity | SWHID | Content-addressable file identity |
| Fuzzy identity | TLSH | Similarity matching for modified code |

All three layers work today, in memory. The planned storage backend is:
- **JanusGraph + Cassandra**: mutable transactional graph (target: 100B+ vertices)
- **WebGraph (Rust)**: compressed immutable bulk analytics (SWH-scale)
- **PostgreSQL + Ent ORM**: GUAC-compatible metadata layer

## Quick Start

Requires Go 1.22+ and Make.

```bash
# Clone and build
git clone https://github.com/abduljaleel/vim.git
cd vim
make build

# Trace the demo finding across a corpus of forks and copies
./bin/vim-cli query examples/mythos/findings.json examples/mythos/corpus

# See every command
./bin/vim-cli help
```

`ingest` and `query` exit with 0 when every finding was used, 2 when results were printed but some findings had to be skipped (they are listed on stderr), and 1 when there is no result.

`make dev-up` starts the databases for the planned backend. Nothing uses them yet, so you don't need it to run VIM.

## Project Status

VIM is in **pre-launch / RFC stage** (April 2026). We are:

- [ ] Assembling initial maintainers from multiple organizations
- [ ] Applying for OpenSSF Sandbox
- [ ] Building core graph infrastructure
- [ ] Shipping Phase 1 GUAC integration

See the [roadmap](https://abduljaleel.github.io/vim/#roadmap) for details.

## Ecosystem Position

VIM is meant to **complement** existing tools, not replace them. None of these integrations exists yet:

| Tool | What it does | How VIM will extend it |
|------|-------------|-------------------|
| **GUAC** | Artifact composition | Add fork lineage and code-level provenance |
| **OSV** | Vuln-to-version mapping | Trace vulns across forks and copies |
| **deps.dev** | Dependency resolution | Track vendored code outside dep trees |
| **Scorecard** | Security posture | Monitor patch propagation across forks |
| **SLSA/Sigstore** | Build integrity | Connect binary provenance to source lineage |

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

All contributions require DCO sign-off (`git commit -s`).

## Security

To report a security vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Governance

VIM targets [OpenSSF](https://openssf.org/) as its governance home (Sandbox -> Incubation -> Graduation). See [GOVERNANCE.md](GOVERNANCE.md).

## Links

- [Website](https://abduljaleel.github.io/vim/)
- [OpenSSF Slack](https://slack.openssf.org) — `#vim` channel (coming soon)
