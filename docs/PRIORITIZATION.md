# Risk-first research prioritization

Don't equate "aggressive" with noisy traffic. Be aggressive about **code coverage, depth and falsification**. Prioritize by risk to assets and quality of evidence.

## Suggested inspection order

1. **Privileged state transitions** — ownership, admin/user role, signer validation, authn/authz, upgrade and governance gates.
2. **Asset conservation** — transfers, fees, collateral, debt, debt shares, rounding, payouts, insolvency, settlement ordering.
3. **External dependencies** — oracle feeds, signatures, cross-program calls, external calls/callbacks, parsers and deserializers.
4. **Temporal logic** — nonce reuse, stale prices, retries, asynchronous callbacks, replay, cache TTL, re-entrancy/state order.
5. **Integration seams** — mismatched assumptions between contracts, indexers, REST APIs, clients and bridges.

## Candidate ranking (triage, not severity)

Score each hypothesis 0–3 on:
- `Asset exposure`: how much valuable security state could be affected.
- `Reachability`: whether an attacker-controlled path exists under realistic conditions.
- `Broken invariant`: strength of evidence that code violates a necessary safety property.
- `Testing feasibility`: feasibility of deterministic isolated reproduction.
- `Freshness`: whether relevant code paths remain unpatched on pinned/recent commits.

Start with candidates scoring highest in reachability and broken-invariant confidence, then attempt **falsification**: write the strongest negative control first. Avoid spending long sessions trying to prove a hypothesis contradicted by actual code.

## Anti-duplicate checklist

Check pinned source and latest upstream HEAD, program exclusions, existing public issues/PRs, advisories, and recognized known issues. A clean public search **cannot guarantee** that a finding has not been privately submitted.
