# Trust Gate on Wellknown: plan

This plan comes from reading Wellknown's public docs on 12 Dec 2026 (`/llms.txt`, `/docs/records`, `/docs/submit`, `/docs/claim`, `/docs/receipts`, `/openapi.json`, `/agents/everything/claim.json`). Nothing has been submitted, claimed or published. Every outward step below waits for abe's yes.

## What a record holds

A record (`/api/v1/agents/{id}`, schema `agent-record-v1`) has three parts:

- **declared**: what sources said, attributed per field. The fields are name, summary, description, publisher, homepage, repository, version, license, protocols, tags, pricing, endpoints (`url`, `type`, `auth`), skills, tools and extra.
- **derived**: capabilities that Wellknown mapped from the declared text, each with a confidence.
- **observed**: what Wellknown measured. That means status (live / recently_observed / unavailable / unknown) with a reason, reliability over 30 days, tool lists from its own `tools/list` handshake, and registry facts.

It also carries `verification` (claimed, proofs) and `provenance` (sources).

Wellknown's rules: no star ratings, no "quality" scores, and nothing it didn't observe itself.

## Can a record carry links or attestations?

- **No third-party attestation field.** A submitted manifest accepts name, kind, summary (300 characters), description (4,000), homepage, repository, publisher, protocols, tags, endpoints, pricing and skills. There is no `links` or `attestations` field. Owner edits (`PATCH /api/v1/agents/{id}`) allow even less: name, summary, description, homepage, tags, kind and pricing.
- **So we can't put a Trust Gate verdict on someone else's record.** Only the verified owner of a record can edit it, and a submission about a package we don't own just attaches to the existing record as a lower-priority source.
- **Signing keys are the closest hook.** A verified owner "can attach Ed25519 public keys so task receipts signed by your agent verify against the record". Trust Gate already signs its attestations the same way Wellknown signs receipts: canonical JSON, then a SHA-256 hex digest, then Ed25519 over the hex, encoded as base64url. Once Trust Gate's *own* record is claimed and its public key attached, anyone can check a Trust Gate attestation against Wellknown's copy of that key.
- **Signed task receipts** (`POST /api/v1/receipts`, needs an API key) record "requester asked provider for task, outcome". A Trust Gate scan could be filed as a receipt with Trust Gate as provider, capability `security.*` and `outputHash` set to the attestation hash. That would make Wellknown count scans on Trust Gate's profile. It's possible, but it stretches what receipts are meant for, so ask before doing it.
- **Evidence documents** (`GET /api/v1/agents/{id}/evidence`) go the other way: Wellknown's observations packaged as signed third-party evidence. Trust Gate can cite a Wellknown evidence digest inside its own attestation. That's a read-only call, but it records an issuance on Wellknown's side, so it's not done yet.

## How the badge reaches people

- **Badge.** `docs/badges/*.svg` plus a markdown snippet, linked to the signed attestation JSON. A server's maintainer can paste it into their README.
- **Wellknown homepage field.** Only the verified owner of Trust Gate's record can point its homepage (or description) at the report page.

## Claim verification

1. **Start:** `POST /api/v1/claims {"agent": "<handle>", "method": "dns_txt" | "well_known_file" | "repo_file" | "github_owner"}`. An anonymous start is limited to 5 per hour per IP.
2. **The response** contains `claim.instructions.snippet`, which is the line to publish: `wellknown-verify=<token>`. The token comes from Wellknown, is valid for 7 days, and allows 50 verify attempts. It also contains `claim.verify.authorization` (`Bearer <verifySecret>`), which is shown only once and must be kept secret.
3. **Publish the line** using one of these:
   - DNS TXT `_wellknown.<domain>`
   - `https://<domain>/.well-known/wellknown-verify.txt`
   - a `.wellknown-verify` file at the root of the repo's default branch
   - `github_owner`: sign in on Wellknown with the GitHub account that owns the repo, which verifies instantly
4. **Verify:** `POST /api/v1/claims/<id>/verify` with that bearer token. An anonymous claim returns a `wk_live_…` key once, with scopes read, submit and owner.

The target must be a domain or repo the record already points at, so a claim can't be pointed somewhere else.

## Rate limits

- Reads: 30 per minute anonymous, higher with a `wk_live_` API key.
- Submissions: 5 per hour anonymous.
- Claims: 5 per hour anonymous. Tokens last 7 days, with 50 verify attempts.

## Does submitting need a public repo or package?

- The endpoint types are `mcp_streamable_http`, `mcp_sse`, `a2a`, `openapi`, `http`, `package_npm` and `package_pypi`. URLs must be on public hosts.
- **A private GitHub repo won't work.** Wellknown can't read it, so the `repo_file` claim can't be verified and a `repository` link would lead nowhere. `github_owner` might still work, because it checks who owns the repo rather than reading files, but the docs don't say whether private repos count.
- **To be useful, the record needs something public:**
  - the GitHub repo made public, or
  - the package published to PyPI (`package_pypi`, `uvx mcp-trust-gate`), or
  - a public report page (for example GitHub Pages) for the homepage.

## Proposed steps (each needs abe's yes)

| # | Step | Outward effect |
|---|---|---|
| 1 | Make `abrsh43210/mcp-trust-gate` public | Code and reports visible to everyone |
| 2 | (Optional) Turn on GitHub Pages for `docs/` | Report page and badges at a public URL |
| 3 | Submit Trust Gate's own manifest: kind `mcp_server`, repository, homepage, endpoint `package_pypi` (only if step 4 happens) or the repo, tags `security`, `mcp`, `sandbox` | Creates an unverified public Wellknown record |
| 4 | (Optional) Publish to PyPI as `mcp-trust-gate` | Public package |
| 5 | Claim the record with `github_owner` or `repo_file` (commit `.wellknown-verify`) | Makes abe the verified owner; returns a `wk_live_` key to keep secret |
| 6 | Attach the attestation public key (`docs/attestations/public-key.json`, keyId `tg_521ea82106eb7093`) to the claimed record | Lets anyone verify Trust Gate attestations against Wellknown |
| 7 | (Optional, ask first) File scans as signed receipts | Scan counts appear on Trust Gate's Wellknown profile |

Nothing in steps 1 to 7 has been done.
