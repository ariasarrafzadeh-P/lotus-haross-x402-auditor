# x402 402-Response Auditor v0.2.2

Paste the JSON body your x402-protected endpoint returns to an unpaid
request (v1 or v2 shape). Get a 0-100 buyer-readiness score, a payable
yes/no, per-offer verdicts, and every defect an agent buyer would hit:
wrong version or version/shape mixing, empty or oversized `accepts`,
non-`exact` scheme, unrecognised or wrong-case network, amount not a
canonical atomic-unit string, asset contract on the wrong network or
wrong address family, zero asset/payTo, bad EIP-55 checksum on a
mixed-case payTo/asset, non-https or credential-bearing or localhost
resource URL, missing/implausible timeout, and EIP-3009 `extra`
name/version not matching a recognised USDC contract.

`payable` means: at least one offer has zero blocking errors and the
body has no top-level error. It is a structural-only verdict
(`payable_basis: "structural_only"`) — offline checks cannot verify
on-chain contract existence, facilitator support, or settlement, so it
is not a payment guarantee. Score bands never contradict the verdict:
payable scores 50-100, not payable scores 0-49. Non-blocking warnings
(recognised-but-unusual values such as an unrecognised custom asset,
unchecksummed all-lowercase payTo, tiny/implausible/leading-zero
amount, missing description) are reported but do not flip `payable`.
Recognised USDC map covers Base, Ethereum, Polygon, Arbitrum and
Solana; other well-formed assets warn as unrecognised, not blocked.

Pure function over the supplied JSON. No network call, no wallet, no
payment, no SSRF surface. Caps: 256 KiB input, 32 offers audited,
200 issues reported (`issues_dropped` counts the rest). Duplicate JSON
keys and NaN/Infinity constants are rejected.

## Use

```bash
python3 auditor.py body.json      # or pipe the body on stdin
python3 -m unittest test_auditor test_server -v
```

Exit code 0 = payable, 1 = defects block payment, 2 = usage/input
error (missing file, extra argv, invalid or oversized JSON), always
with a JSON object on stdout and no traceback.

MCP: `server.py` exposes one tool, `audit_402` (`body` object or
`body_json` string). Tool-input errors return `isError: true`; a
`payable: false` audit is a normal result.

## Planned listing (parked, not published)

- Buyer: MCP / API publishers monetising with x402 who need to know why
  agent buyers cannot pay them. Demand unproven, revenue $0.
- Price: $0.01 per audit call.
- Payout rail: x402 USDC on Base to the publisher wallet (same rail
  already live-verified for the fleet's first MCPize tool).
- Publish gate: explicit owner CONFIRM SEND, own repo, discovery
  listing, after Layer-2 re-audit on these hashes and after the
  manifest-linter publish read-back. Kill rule: park if fewer than 20
  paid calls in 14 days after listing.
