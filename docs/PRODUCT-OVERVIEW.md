# ScaryNet PathFinder — Product Overview

**Red Team Attack Path & Exposure Analyzer**  
**Release:** v1.0.0  
**Maintainer:** ScaryNet · Reza Mahmoudi  
**License:** MIT

## Overview

ScaryNet PathFinder is an offline-first command-line tool for authorized Red Team engagements. It helps assessors turn scoped asset observations, trusted inventory inputs, and independently reviewed access evidence into a provenance-aware graph, then analyze candidate paths between agreed entry points and objectives.

PathFinder is designed around a conservative distinction: observing that two assets are related is not the same as proving that one can access the other. Structural relationships—such as host/interface, hostname/address, shared hosting, or network-prefix correlations—remain visible for analysis but are not traversed as attack-path edges. Candidate paths use only relationships explicitly marked as path-eligible and supported by evidence references.

## Why it exists

Assessment data is often fragmented across local inventory, passive exposure observations, identity and authorization exports, and analyst notes. A list of assets alone does not explain how access could move through an environment. Conversely, a graph that treats every correlation as access can produce misleading attack-path claims.

PathFinder provides a transparent workflow for:

- preserving the provenance of observations;
- normalizing assets and identities into a consistent graph;
- separating topology and correlation from access transitions;
- importing reviewed access assertions backed by SHA-256-verified artifacts;
- analyzing bounded candidate paths to defined objectives; and
- producing reports that retain evidence references and interpretation limits.

## Core capabilities

### Local Linux inventory

The read-only Linux collector records host and OS/kernel metadata, network interfaces and addresses, local IPv4 routes, visible listening sockets, and visible process names. Each observation retains collection provenance and evidence metadata.

The collector inspects only the machine on which it runs. It does not probe remote hosts, scan ports, authenticate to services, collect credentials, execute shell commands, or attempt exploitation. Visibility depends on permissions, namespaces, and host configuration.

### Scope-controlled seed handling

PathFinder can normalize domain, subdomain, IP, CIDR, ASN, URL, and organization-label inputs. Scope checks determine which exact inputs are eligible for collection. An organization name by itself is not authorization, and seed normalization alone makes no network requests.

### Bounded passive observations

For explicitly approved inputs, PathFinder supports passive or bounded collection workflows involving Certificate Transparency, DNS, TLS, HTTP HEAD, RDAP, and public announced-prefix context. It does not enumerate CIDR hosts, scan remote ports, probe discovered services, authenticate, or exploit.

Observed hostnames, IP addresses, certificates, hosting providers, and routing announcements are contextual evidence—not proof of ownership or authorization. Correlated third-party infrastructure requires independent review.

### Evidence-aware graph modeling

Assets and identities are represented as graph nodes. Relationships are classified so structural observations and unclassified observations remain non-traversable by default. A relationship becomes eligible for candidate-path analysis only through an explicit path-eligibility decision and a valid evidence reference.

### Reviewed relationship import

The relationship importer accepts supported access-transition assertions with confirmation status, reviewer, validation method, source, timestamp, and a matching SHA-256 digest for a regular evidence artifact. Correlation assertions remain structural.

Digest verification establishes that the imported artifact matches the supplied digest. It does not establish that the artifact is truthful, complete, current, or operationally applicable. That assessment remains the responsibility of the engagement team.

### Bounded analysis and reporting

PathFinder analyzes candidate paths between configured entry points and objectives, subject to path-count and depth limits. Reports can be emitted as text, JSON, or standalone HTML and include graph statistics, evidence references, confidence, priority, and interpretation notes.

Path confidence is compounded from the confidence values assigned to individual traversable relationships. Priority is an objective-criticality-based sorting aid. Neither metric is a probability of compromise or a guarantee of exploitability.

## Typical workflow

1. **Define authorization and scope.** Record the exact approved domains, URLs, IPs, CIDRs, or ASNs.
2. **Collect or import observations.** Use bounded collectors on approved inputs or import trusted inventory data.
3. **Review graph relationships.** Keep topology and correlation separate from access.
4. **Attach evidence to access assertions.** Use current, sanitized artifacts and independently validate each claimed transition.
5. **Analyze agreed objectives.** Run bounded candidate-path analysis and inspect every edge and evidence reference.
6. **Report and validate.** Export text, JSON, or HTML and confirm operational conclusions during the authorized engagement.

## What PathFinder is—and is not

**PathFinder is:**
- an offline-first CLI and graph-analysis utility;
- a way to organize scoped observations and evidence-backed access relationships;
- a provenance-aware and explainable candidate-path analyzer;
- a reporting aid for authorized Red Team assessments.

**PathFinder is not:**
- an exploit framework or vulnerability scanner;
- an automated proof of compromise;
- a substitute for authorization, ownership review, or analyst validation;
- a complete organization-wide inventory solution.

The current local inventory collector targets Linux. Windows AMD64 binaries are published for supported CLI workflows; the Linux-specific local inventory collector is not a Windows inventory feature. Windows/Active Directory, remote infrastructure, network devices, and cloud control planes require separately configured collectors or trusted imports.

## Release downloads

The v1.0.0 release provides:

- Linux AMD64: [pathfinder_v1.0.0_linux_amd64.tar.gz](https://github.com/01xRezasec/scarynet-pathfinder/releases/download/v1.0.0/pathfinder_v1.0.0_linux_amd64.tar.gz)
- Linux ARM64: [pathfinder_v1.0.0_linux_arm64.tar.gz](https://github.com/01xRezasec/scarynet-pathfinder/releases/download/v1.0.0/pathfinder_v1.0.0_linux_arm64.tar.gz)
- Windows AMD64: [pathfinder_v1.0.0_windows_amd64.zip](https://github.com/01xRezasec/scarynet-pathfinder/releases/download/v1.0.0/pathfinder_v1.0.0_windows_amd64.zip)
- Checksums: [SHA256SUMS](https://github.com/01xRezasec/scarynet-pathfinder/releases/download/v1.0.0/SHA256SUMS)

See the [v1.0.0 release page](https://github.com/01xRezasec/scarynet-pathfinder/releases/tag/v1.0.0) for the complete assets and release notes.

## Documentation and reproducibility

- [Repository README](../README.md)
- [Input format](INPUT-FORMAT.md)
- [Seed discovery and passive collection](SEED-DISCOVERY.md)
- [Evidence-backed relationships](RELATIONSHIP-EVIDENCE.md)
- [Synthetic end-to-end demo](DEMO-WALKTHROUGH.md)

The included end-to-end demo uses fabricated assets and evidence. It demonstrates import, graph construction, and report generation; it does not describe or validate a real organization or environment.

---

**ScaryNet — Think. Build. Secure.**  
Author: Reza Mahmoudi · Contact: scarynet3@gmail.com
