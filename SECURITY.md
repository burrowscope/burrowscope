# Security policy

BurrowScope handles vCenter credentials and describes your infrastructure,
so security reports get priority.

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub: **Security →
Report a vulnerability** on this repository. Don't open a public issue or
pull request.

Include what you found, how to reproduce it, the version (`burrowscope
-version`), and your OS.

You can expect:

- an acknowledgement within 3 working days;
- an assessment, and a fix or a plan, within 14 days for serious issues;
- credit in the release notes, if you'd like it.

Please give us a reasonable time to fix the problem before you disclose it.

## Supported versions

Only the latest release gets security fixes.

## Scope

BurrowScope is a local, read-only tool. It serves its UI on loopback only,
or on loopback via a container's published port. [docs/security.md](docs/security.md)
describes the threat model and the controls in place.

In scope, for example:

- reading or changing BurrowScope's data from another local user's process,
  a web page, or another origin;
- XSS from inventory data or a crafted saved scan;
- a saved scan that crashes BurrowScope or exhausts memory beyond the
  documented limits;
- any write to vCenter;
- credentials or the private link leaking to logs, disk or other processes.

Out of scope:

- attacks that need root, administrator, or `docker` group access on the
  machine running BurrowScope;
- publishing the container's port beyond the host's loopback, or using
  `--network host`, against the documentation;
- vulnerabilities in vCenter itself.
