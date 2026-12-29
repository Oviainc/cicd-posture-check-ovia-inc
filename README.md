# CI/CD Posture Check, an OVIA original

Score the CI/CD security posture of a GitHub organisation from an exported inventory of members, tokens, repositories and workflows.

Sample output, weak-posture sample (trimmed):

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

Run it: `python3 cicd_posture_check.py --inventory samples/weak-posture-org.json`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the CI/CD compromise posture checker, built by OVIA: a local, offline posture checker for a GitHub organisation and the CI configuration around it, working from an inventory the operator exports and supplies, covering members, tokens, repositories and workflow configuration. Nothing supplied to the checker leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

When a CI pipeline is compromised, the blast radius is the whole organisation: every repo the tokens can touch, every workflow that runs on trust. Posture questions deserve answers before an incident asks them, and the answers sit in configuration the operator already owns. This checker reads that exported inventory locally and scores the posture, with no network access and no credentials handled.

# CI/CD Compromise Posture Checker

A local, offline posture checker for a GitHub organisation and the
CI configuration around the organisation. Python 3, standard
library only, no network access. Nothing supplied to the checker
leaves the machine.

**The inventory is operator-exported and operator-supplied.** An
operator exports or assembles a JSON inventory of the operator's
own organisation — members, tokens, repositories, workflow
defaults, environments, secrets — and hands the file to the
checker. The checker verifies nothing live: no GitHub API calls,
no live probing, no credential use. Every verdict describes the
supplied inventory, exactly as supplied, and nothing beyond the
supplied inventory.

## The case the checker encodes

Case summary, per 1Password's own disclosure of the November 2026
incident (investigation began Nov 19, 2026; re-check the
disclosure itself for updates, corrections and any later
findings): one employee's corporate GitHub account was
compromised. That single account reached source code, let
malicious code be pushed toward backend services, opened CI/CD
access, and downloaded a subset of customer administrative
metadata. Vault contents were never accessible — by design, the
product held. The pipeline around the product did not.

The lesson the checker encodes: a compromise stops being a
one-account event when one account holds standing access, push
rights to production paths, broad tokens and CI secrets within
reach. Every check below maps to a step of that path.

## Usage

```bash
python3 cicd_posture_check.py --inventory path/to/inventory.json
python3 cicd_posture_check.py path/to/inventory.json
python3 cicd_posture_check.py --inventory path/to/inventory.json --json
```

Worked examples ship in `samples/`:

```bash
python3 cicd_posture_check.py --inventory samples/weak-posture-org.json
python3 cicd_posture_check.py --inventory samples/hardened-org.json
```

Exit codes: `1` when any critical finding exists, `0` otherwise,
`2` on a usage or input error. With `--json`, the report prints as
parseable JSON with per-check results, finding counts, the score
and the verdict.

Sample output, weak-posture sample (trimmed):

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

## Inventory schema

Top level is one JSON object. A field missing from the inventory
is treated as **unknown** and flagged honestly — never passed
silently — because an export gap is not evidence of a control.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Field notes:

- `members[].role` — `owner`, `admin` or `member`.
- `tokens[].type` — `classic PAT`, `fine-grained PAT`,
  `deploy key` or `app token`. An optional `tokens[].repo` names
  the repo a deploy key belongs to.
- `repos[].production` — optional marker for a release /
  production repo. When the marker is absent, a repo carrying an
  environment named `production` counts as a production repo.
- `repos[].actions_policy` — `all`, `selected` or `local only`.
- `third_party_actions[].pinned_to` — `sha`, `tag` or `branch`.
- `public_repo` may be omitted when `visibility` states `public`
  or `private`; the checker reads either field.

## The eight checks, mapped to the incident path

1. **Single-account blast radius** — the compromised-account step.
   Flags owners/admins without two-factor authentication, 2FA not
   required org-wide, and SSO not enforced. Severity rises to
   critical when weaknesses combine — SSO off together with no
   org-wide 2FA requirement, or a privileged account without 2FA
   under an org that does not require 2FA.
2. **Stale access** — standing access nobody watches. Members and
   outside collaborators inactive beyond 90 days flag high;
   owners/admins inactive beyond 90 days flag critical.
3. **Over-broad tokens** — the keys a compromised account leaves
   behind. Classic PATs carrying `repo` or `admin` scopes flag
   high; tokens with no expiry flag high; deploy keys with write
   access flag high; tokens older than 180 days flag medium.
4. **Unprotected release paths** — the push step. Unprotected
   default branch, zero required reviews, CODEOWNERS not
   enforced, and unsigned commits allowed each flag high;
   unprotected branch combined with zero required reviews flags
   critical.
5. **CI permission defaults** — the opened CI/CD door. Default
   workflow token permissions set to `write` flag high; an
   actions policy of `all` flags medium.
6. **Unpinned third-party actions** — third-party code inside the
   pipeline. Actions pinned to a tag or a branch rather than a
   full commit SHA flag medium, and high on production repos.
7. **Self-hosted runners on public repos** — fork pull-request
   code executing on the operator's own machines flags critical.
8. **Environment gates and secret rotation** — CI secrets within
   reach. A production environment holding secrets with no
   required reviewers flags high; a secret unrotated beyond 365
   days flags medium.

## Verdicts and score

The report scores checks passed out of eight, lists every finding
with the inventory evidence behind the finding, and closes with
one of two verdicts:

- **POSTURE HOLDS ON SUPPLIED INVENTORY** — no critical and no
  high findings. Medium and unknown findings still print and
  still count against the score.
- **FINDINGS TO CLOSE** — at least one critical or high finding,
  listed in full.

The caveat prints with every report: the verdict covers only the
supplied inventory, and a compromised account's active session is
not visible to a posture scan.

## Documented limits

- **Supplied data only.** The checker reads one JSON file. Wrong
  or stale export data produces a wrong or stale verdict, and
  anything the export left out stays unexamined.
- **Posture, not detection.** The checker cannot see an active
  session, a live token in use, a push that already happened, or
  any runtime behaviour. A holding verdict is not evidence that
  no compromise is under way.
- **GitHub shape.** The schema models GitHub organisations and
  GitHub Actions. Other forges and CI systems need an inventory
  translated into the schema, and translation choices belong to
  the operator.
- **Thresholds are stated, not hidden.** 90 days for stale access,
  180 days for token age, 365 days for secret rotation. Operators
  who run tighter thresholds should read medium findings as
  prompts, not as passes.
- **Production marking.** Checks that weigh production repos rely
  on the `production` marker or a `production` environment name
  in the inventory. An unmarked production repo scores as a
  regular repo on the checks where severity depends on the mark.
- **Pattern judgement, not proof.** A flag states that the
  supplied inventory matches a step of the disclosed compromise
  path. Closing a finding still takes a human decision on the
  live system, followed by a fresh export and a re-run.

## Remediation order

Close critical findings first: privileged accounts without 2FA
under a weak org policy, stale owners, unprotected branches with
zero required reviews, and self-hosted runners on public repos.
Then the high findings: broad and non-expiring tokens, write
defaults in CI, production environments without reviewers. Pin
every third-party action to a full commit SHA, rotate secrets
past the year mark, and remove access from accounts inactive
beyond 90 days — or record a named exception with a review date.

## Tests

Offline unit tests cover every check, the missing-field honesty
rule, score math, both samples, CLI exit codes, JSON output, and
a guard test asserting the checker source carries no network or
process-spawning modules:

```bash
python3 -m unittest test_cicd_posture_check -v
```

## Sources

- 1Password's own public disclosure of the November 2026
  incident (investigation began Nov 19, 2026) — the case summary
  above follows the disclosure; re-check the disclosure for
  updates before relying on any detail.

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Listed in [awesome-cyber-security](https://github.com/okhosting/awesome-cyber-security/pull/128).

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
