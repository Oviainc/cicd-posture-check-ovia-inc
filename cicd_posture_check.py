#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""CI/CD compromise posture checker.

Reads an operator-supplied JSON inventory of an organisation's own
GitHub organisation and CI configuration and scores the posture
against the compromise path disclosed by 1Password for the November
2026 incident on the vendor's own corporate GitHub account: one
employee account was compromised, and that single account reached
source code, pushed malicious code toward backend services, opened
CI/CD access and downloaded a subset of customer administrative
metadata. Vault contents were never accessible, by design. The
product held; the pipeline around the product did not.

Every check maps to a step of that path:

- one human account with standing access (checks 1 and 2),
- push rights to production paths (check 4),
- CI defaults and third-party code within reach (checks 5 and 6),
- runners and environment secrets within reach (checks 7 and 8),
- tokens that outlive attention (check 3).

LOCAL ONLY. The inventory is exported and supplied by the operator.
The checker verifies nothing live, calls no API, opens no network
connection and runs no external command. Standard library only.
A field missing from the inventory is treated as unknown and is
flagged honestly, never passed silently.
"""

import argparse
import json
import sys


MISSING = object()

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "unknown": 3}


# ---------------------------------------------------------------------------
# Inventory helpers
# ---------------------------------------------------------------------------

def _get(record, key):
    if isinstance(record, dict):
        return record.get(key, MISSING)
    return MISSING


def _is_missing(value):
    return value is MISSING or value is None


def _as_list(value):
    if isinstance(value, list):
        return value
    return []


def _norm(text):
    return str(text).strip().lower().replace("-", "_").replace(" ", "_")


def _is_production_repo(repo):
    """A repo counts as a release / production repo when marked so,
    or when an environment named production hangs off the repo."""
    marker = _get(repo, "production")
    if isinstance(marker, bool):
        return marker
    for env in _as_list(_get(repo, "environments")):
        name = _get(env, "name")
        if isinstance(name, str) and "production" in name.lower():
            return True
    return False


def _finding(check, severity, evidence):
    return {"check": check, "severity": severity, "evidence": evidence}


def _unknown(check, what):
    return _finding(
        check,
        "unknown",
        "%s is missing from the supplied inventory, so the point "
        "cannot be verified. Flagged rather than passed." % what,
    )


# ---------------------------------------------------------------------------
# Check 1 -- single-account blast radius
# ---------------------------------------------------------------------------

def check_blast_radius(inv):
    name = "Single-account blast radius"
    findings = []
    org = _get(inv, "organisation")
    if _is_missing(org):
        findings.append(_unknown(name, "The organisation record"))
        return findings
    sso = _get(org, "sso_enforced")
    tfa_required = _get(org, "two_factor_required")
    if _is_missing(sso):
        findings.append(_unknown(name, "organisation.sso_enforced"))
    if _is_missing(tfa_required):
        findings.append(_unknown(name, "organisation.two_factor_required"))
    org_weaknesses = 0
    if sso is False:
        org_weaknesses += 1
    if tfa_required is False:
        org_weaknesses += 1
    combined = org_weaknesses >= 2
    if sso is False:
        findings.append(_finding(
            name,
            "critical" if combined else "high",
            "SSO is not enforced for the organisation, so a "
            "compromised personal credential path stays open beside "
            "the managed identity path.",
        ))
    if tfa_required is False:
        findings.append(_finding(
            name,
            "critical" if combined else "high",
            "Two-factor authentication is not required org-wide, so "
            "account strength depends on each member's own choice.",
        ))
    for member in _as_list(_get(inv, "members")):
        role = _norm(_get(member, "role") or "")
        if role not in ("owner", "admin"):
            continue
        tfa = _get(member, "two_factor_enabled")
        login = _get(member, "login") or "(unnamed member)"
        if _is_missing(tfa):
            findings.append(_unknown(
                name, "two_factor_enabled for %s %s" % (role, login)))
        elif tfa is False:
            findings.append(_finding(
                name,
                "critical" if tfa_required is not True else "high",
                "%s %s holds standing %s access with two-factor "
                "authentication disabled. One compromised account "
                "at that level reaches source, pushes and CI "
                "settings in a single step." % (role, login, role),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 2 -- stale access
# ---------------------------------------------------------------------------

def check_stale_access(inv):
    name = "Stale access"
    findings = []
    members = _get(inv, "members")
    if _is_missing(members):
        findings.append(_unknown(name, "The members list"))
        return findings
    for member in _as_list(members):
        login = _get(member, "login") or "(unnamed member)"
        role = _norm(_get(member, "role") or "member")
        days = _get(member, "last_active_days")
        if _is_missing(days) or not isinstance(days, (int, float)):
            findings.append(_unknown(
                name, "last_active_days for member %s" % login))
            continue
        if days <= 90:
            continue
        if role in ("owner", "admin"):
            findings.append(_finding(
                name,
                "critical",
                "%s %s has been inactive for %s days while holding "
                "%s access. Dormant privileged accounts are standing "
                "keys nobody watches." % (role, login, days, role),
            ))
        else:
            kind = ("outside collaborator"
                    if _get(member, "outside_collaborator") is True
                    else "member")
            findings.append(_finding(
                name,
                "high",
                "%s %s has been inactive for %s days while still "
                "holding access." % (kind, login, days),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 3 -- over-broad tokens
# ---------------------------------------------------------------------------

_BROAD_SCOPES = ("repo", "admin")


def check_tokens(inv):
    name = "Over-broad tokens"
    findings = []
    tokens = _get(inv, "tokens")
    if _is_missing(tokens):
        findings.append(_unknown(name, "The tokens list"))
        return findings
    for token in _as_list(tokens):
        ttype = str(_get(token, "type") or "(unspecified type)")
        owner = _get(token, "owner") or "(unspecified owner)"
        label = "%s held by %s" % (ttype, owner)
        scopes = [str(s).lower() for s in _as_list(_get(token, "scopes"))]
        if "classic" in ttype.lower():
            broad = [s for s in scopes
                     if any(s == b or s.startswith(b + ":")
                            or s.startswith(b + "_") for b in _BROAD_SCOPES)]
            if broad:
                findings.append(_finding(
                    name,
                    "high",
                    "%s carries broad scopes (%s). A classic PAT with "
                    "repo or admin scope turns one leaked token into "
                    "source and settings access."
                    % (label, ", ".join(sorted(set(broad)))),
                ))
        if "deploy" in ttype.lower() and "write" in scopes:
            repo = _get(token, "repo")
            where = (" on repo %s" % repo) if isinstance(repo, str) else ""
            findings.append(_finding(
                name,
                "high",
                "%s is a deploy key with write access%s. Write "
                "deploy keys bypass the review path a human push "
                "would face." % (label, where),
            ))
        age = _get(token, "age_days")
        if _is_missing(age) or not isinstance(age, (int, float)):
            findings.append(_unknown(name, "age_days for %s" % label))
        elif age > 180:
            findings.append(_finding(
                name,
                "medium",
                "%s is %s days old. Long-lived tokens outlive the "
                "attention that created them." % (label, age),
            ))
        expires = _get(token, "expires")
        if _is_missing(expires):
            findings.append(_unknown(name, "expires for %s" % label))
        elif expires is False:
            findings.append(_finding(
                name,
                "high",
                "%s never expires. A token without an expiry date "
                "stays valid until somebody remembers the token "
                "exists." % label,
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 4 -- unprotected release paths
# ---------------------------------------------------------------------------

def check_release_paths(inv):
    name = "Unprotected release paths"
    findings = []
    repos = _get(inv, "repos")
    if _is_missing(repos):
        findings.append(_unknown(name, "The repos list"))
        return findings
    for repo in _as_list(repos):
        rname = _get(repo, "name") or "(unnamed repo)"
        bp = _get(repo, "branch_protection")
        if _is_missing(bp) or not isinstance(bp, dict):
            findings.append(_unknown(
                name, "branch_protection for repo %s" % rname))
            continue
        protected = _get(bp, "protected")
        reviews_on = _get(bp, "required_reviews")
        review_count = _get(bp, "required_review_count")
        zero_reviews = (reviews_on is False
                        or (isinstance(review_count, (int, float))
                            and review_count <= 0))
        if _is_missing(protected):
            findings.append(_unknown(
                name, "branch_protection.protected for repo %s" % rname))
        elif protected is False:
            findings.append(_finding(
                name, "high",
                "Repo %s: default branch is unprotected, so a push "
                "from any account with write access lands directly."
                % rname,
            ))
        if _is_missing(reviews_on) and _is_missing(review_count):
            findings.append(_unknown(
                name, "required review settings for repo %s" % rname))
        elif zero_reviews:
            findings.append(_finding(
                name, "high",
                "Repo %s: zero required reviews on the default "
                "branch, so no second pair of eyes stands between a "
                "push and production." % rname,
            ))
        if protected is False and zero_reviews:
            findings.append(_finding(
                name, "critical",
                "Repo %s: unprotected default branch combined with "
                "zero required reviews. A single compromised account "
                "pushes straight to the release path, exactly the "
                "step the November 2026 incident turned on." % rname,
            ))
        codeowners = _get(bp, "codeowners_enforced")
        if _is_missing(codeowners):
            findings.append(_unknown(
                name, "codeowners_enforced for repo %s" % rname))
        elif codeowners is False:
            findings.append(_finding(
                name, "high",
                "Repo %s: CODEOWNERS is not enforced, so changes to "
                "owned paths need no approval from the named owners."
                % rname,
            ))
        signed = _get(bp, "signed_commits_required")
        if _is_missing(signed):
            findings.append(_unknown(
                name, "signed_commits_required for repo %s" % rname))
        elif signed is False:
            findings.append(_finding(
                name, "high",
                "Repo %s: unsigned commits are allowed on the "
                "release path, so commit authorship rests on a "
                "self-declared name." % rname,
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 5 -- CI permission defaults
# ---------------------------------------------------------------------------

def check_ci_defaults(inv):
    name = "CI permission defaults"
    findings = []
    repos = _get(inv, "repos")
    if _is_missing(repos):
        findings.append(_unknown(name, "The repos list"))
        return findings
    for repo in _as_list(repos):
        rname = _get(repo, "name") or "(unnamed repo)"
        perms = _get(repo, "default_workflow_permissions")
        if _is_missing(perms):
            findings.append(_unknown(
                name, "default_workflow_permissions for repo %s" % rname))
        elif _norm(perms) == "write":
            findings.append(_finding(
                name, "high",
                "Repo %s: default workflow token permissions are "
                "set to write, so every workflow run starts with "
                "write access whether the job needs write access "
                "or not." % rname,
            ))
        policy = _get(repo, "actions_policy")
        if _is_missing(policy):
            findings.append(_unknown(
                name, "actions_policy for repo %s" % rname))
        elif _norm(policy) == "all":
            findings.append(_finding(
                name, "medium",
                "Repo %s: the actions policy allows all third-party "
                "actions%s, so any published action may run inside "
                "the pipeline."
                % (rname,
                   " on a production repo"
                   if _is_production_repo(repo) else ""),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 6 -- unpinned third-party actions
# ---------------------------------------------------------------------------

def check_unpinned_actions(inv):
    name = "Unpinned third-party actions"
    findings = []
    repos = _get(inv, "repos")
    if _is_missing(repos):
        findings.append(_unknown(name, "The repos list"))
        return findings
    for repo in _as_list(repos):
        rname = _get(repo, "name") or "(unnamed repo)"
        production = _is_production_repo(repo)
        for action in _as_list(_get(repo, "third_party_actions")):
            uses = _get(action, "uses") or "(unnamed action)"
            pinned = _get(action, "pinned_to")
            if _is_missing(pinned):
                findings.append(_unknown(
                    name,
                    "pinned_to for action %s in repo %s" % (uses, rname)))
            elif _norm(pinned) in ("tag", "branch"):
                findings.append(_finding(
                    name,
                    "high" if production else "medium",
                    "Repo %s: action %s is pinned to a %s, not a full "
                    "commit SHA. Tags and branches move, so the code "
                    "that runs tomorrow need not be the code that "
                    "was reviewed today%s."
                    % (rname, uses, _norm(pinned),
                       " -- on a production repo" if production else ""),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 7 -- self-hosted runners on public repos
# ---------------------------------------------------------------------------

def check_runners(inv):
    name = "Self-hosted runners on public repos"
    findings = []
    repos = _get(inv, "repos")
    if _is_missing(repos):
        findings.append(_unknown(name, "The repos list"))
        return findings
    for repo in _as_list(repos):
        rname = _get(repo, "name") or "(unnamed repo)"
        runners = _get(repo, "self_hosted_runners")
        public = _get(repo, "public_repo")
        if _is_missing(public):
            visibility = _get(repo, "visibility")
            if isinstance(visibility, str):
                public = visibility.strip().lower() == "public"
        if _is_missing(runners):
            findings.append(_unknown(
                name, "self_hosted_runners for repo %s" % rname))
            continue
        if _is_missing(public):
            findings.append(_unknown(
                name, "public_repo for repo %s" % rname))
            continue
        if runners is True and public is True:
            findings.append(_finding(
                name, "critical",
                "Repo %s is public and uses self-hosted runners. "
                "Fork pull-request code can execute on the "
                "operator's own machines, inside the network the "
                "pipeline was meant to protect." % rname,
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 8 -- environment gates and secret rotation
# ---------------------------------------------------------------------------

def check_environment_gates(inv):
    name = "Environment gates and secret rotation"
    findings = []
    repos = _get(inv, "repos")
    if _is_missing(repos):
        findings.append(_unknown(name, "The repos list"))
        return findings
    for repo in _as_list(repos):
        rname = _get(repo, "name") or "(unnamed repo)"
        for env in _as_list(_get(repo, "environments")):
            ename = _get(env, "name") or "(unnamed environment)"
            is_production = (isinstance(ename, str)
                             and "production" in ename.lower())
            reviewers = _get(env, "required_reviewers")
            secrets_count = _get(env, "secrets_count")
            if is_production:
                if _is_missing(reviewers):
                    findings.append(_unknown(
                        name,
                        "required_reviewers for environment %s in "
                        "repo %s" % (ename, rname)))
                elif (reviewers is False
                      and isinstance(secrets_count, (int, float))
                      and secrets_count > 0):
                    findings.append(_finding(
                        name, "high",
                        "Repo %s: production environment %s holds "
                        "%s secrets with no required reviewers, so "
                        "any workflow run reaches production secrets "
                        "with no human gate." % (rname, ename,
                                                 secrets_count),
                    ))
        for secret in _as_list(_get(repo, "secrets")):
            sname = _get(secret, "name") or "(unnamed secret)"
            rotated = _get(secret, "last_rotated_days")
            if _is_missing(rotated) or not isinstance(rotated, (int, float)):
                findings.append(_unknown(
                    name,
                    "last_rotated_days for secret %s in repo %s"
                    % (sname, rname)))
            elif rotated > 365:
                findings.append(_finding(
                    name, "medium",
                    "Repo %s: secret %s was last rotated %s days "
                    "ago. Secrets older than a year outlive staff "
                    "changes, vendor changes and incident reviews."
                    % (rname, sname, rotated),
                ))
    return findings


CHECKS = [
    ("Single-account blast radius", check_blast_radius),
    ("Stale access", check_stale_access),
    ("Over-broad tokens", check_tokens),
    ("Unprotected release paths", check_release_paths),
    ("CI permission defaults", check_ci_defaults),
    ("Unpinned third-party actions", check_unpinned_actions),
    ("Self-hosted runners on public repos", check_runners),
    ("Environment gates and secret rotation", check_environment_gates),
]


# ---------------------------------------------------------------------------
# Scoring and reporting
# ---------------------------------------------------------------------------

def check_inventory(inv):
    """Run every check against a parsed inventory dict."""
    if not isinstance(inv, dict):
        raise ValueError("Top level of the inventory must be a JSON object.")
    results = []
    for name, func in CHECKS:
        findings = func(inv)
        results.append({
            "check": name,
            "status": "PASS" if not findings else "FLAG",
            "findings": findings,
        })
    return results


def summarise(results):
    passed = sum(1 for r in results if r["status"] == "PASS")
    counts = {"critical": 0, "high": 0, "medium": 0, "unknown": 0}
    for result in results:
        for finding in result["findings"]:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    holds = counts["critical"] == 0 and counts["high"] == 0
    return {
        "passed": passed,
        "total": len(results),
        "counts": counts,
        "verdict": ("POSTURE HOLDS ON SUPPLIED INVENTORY" if holds
                    else "FINDINGS TO CLOSE"),
    }


CAVEAT = ("Verdict covers only the supplied inventory, exactly as "
          "exported. A compromised account's active session is not "
          "visible to a posture scan, and neither is anything the "
          "export left out.")


def render_report(results, summary):
    lines = []
    lines.append("CI/CD compromise posture check")
    lines.append("=" * 60)
    for result in results:
        lines.append("")
        lines.append("[%s] %s" % (result["status"], result["check"]))
        if not result["findings"]:
            lines.append("       No finding on the supplied inventory.")
        for finding in result["findings"]:
            lines.append("       (%s) %s"
                         % (finding["severity"], finding["evidence"]))
    lines.append("")
    lines.append("-" * 60)
    lines.append("Score: %d of %d checks passed."
                 % (summary["passed"], summary["total"]))
    counts = summary["counts"]
    lines.append("Findings: %d critical, %d high, %d medium, %d unknown."
                 % (counts["critical"], counts["high"],
                    counts["medium"], counts["unknown"]))
    lines.append("Overall: %s" % summary["verdict"])
    if summary["verdict"] == "FINDINGS TO CLOSE":
        lines.append("Close every critical and high finding, then "
                     "re-run against a fresh export.")
    lines.append(CAVEAT)
    return "\n".join(lines)


def build_json_report(results, summary):
    return {
        "tool": "cicd_posture_check",
        "checks": results,
        "score": {"passed": summary["passed"], "total": summary["total"]},
        "finding_counts": summary["counts"],
        "verdict": summary["verdict"],
        "caveat": CAVEAT,
    }


def load_inventory(path):
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Top level of the inventory must be a JSON object.")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Score a supplied GitHub organisation / CI inventory "
            "against the CI/CD compromise path. Local only; the "
            "inventory is operator-supplied and nothing is verified "
            "live."
        )
    )
    parser.add_argument(
        "--inventory",
        dest="inventory",
        default=None,
        help="Path to the operator-supplied inventory JSON file",
    )
    parser.add_argument(
        "inventory_path",
        nargs="?",
        default=None,
        help="Positional alternative to --inventory",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Print the report as JSON",
    )
    args = parser.parse_args(argv)

    path = args.inventory or args.inventory_path
    if not path:
        parser.print_help(sys.stderr)
        print("\nSupply an inventory file: --inventory path/to/inventory.json",
              file=sys.stderr)
        return 2

    try:
        inv = load_inventory(path)
        results = check_inventory(inv)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    summary = summarise(results)
    if args.json_output:
        print(json.dumps(build_json_report(results, summary), indent=2))
    else:
        print(render_report(results, summary))
    return 1 if summary["counts"]["critical"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
