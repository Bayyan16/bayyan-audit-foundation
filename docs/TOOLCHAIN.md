# Target-specific tools — staged installation

**Install only after a program's scope and code stack are established.** Avoid downloading gigabytes of toolchains for unused ecosystems.

Web/API: Burp or OWASP ZAP; Semgrep/CodeQL for source review; local request replay where explicitly permitted.

SQL/RCE: source tracing and local integration tests first; sqlmap for specifically authorized self-owned test apps; use no live automated exploitation by default.

EVM: Foundry (`forge`, `cast`, `anvil`), Slither, then Echidna/Medusa for stateful invariants.

Solana: cargo, Solana toolchain, LiteSVM/Mollusk and Trident as supported by the pinned program version.

Operational: Git, Docker, Python 3, OpenCode, OpenKodo `ok`. WSL2 Ubuntu recommended for Linux tools.

**Resource tiers:** default lean = static review + focused unit tests. Medium = local EVM forks/test validator. Heavy = fuzzing/invariant campaigns with memory caps and artifact retention policy.

Do not install third-party MCP skills by piping unreviewed scripts into a shell. Use vetted official sources and record versions.
