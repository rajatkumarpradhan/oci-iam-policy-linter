"""A static linter for OCI IAM policy statements.

Parses policy statements of the form

    Allow <subject> to <verb> <resource-type> in <scope> [where <conditions>]

and reports statements that grant more access than a least-privilege review
would accept: wildcard subjects, `manage all-resources`, tenancy-wide grants,
wildcard resource types, and missing conditions.

The linter is offline and works on text; it does not call OCI and does not know
your compartment names beyond what the statements say.

Severity levels: critical, high, medium, low.
"""

import json
import re
import sys

VERBS = ("inspect", "read", "use", "manage")
SEVERITIES = ("low", "medium", "high", "critical")

STATEMENT_RE = re.compile(
    r"^Allow\s+(?P<subject>.+?)\s+to\s+(?P<verb>[A-Za-z]+)\s+"
    r"(?P<resource>[A-Za-z0-9\-\*\.]+)\s+in\s+(?P<scope>.+?)"
    r"(?:\s+where\s+(?P<conditions>.+))?$"
)


def parse_statement(text):
    """Parse one policy statement into its parts.

    Raises ValueError when the statement does not match the grammar.
    """
    cleaned = " ".join(text.split())
    if not cleaned:
        raise ValueError("empty statement")
    match = STATEMENT_RE.match(cleaned)
    if not match:
        raise ValueError("does not match 'Allow <subject> to <verb> <resource> in <scope> [where ...]'")
    parts = match.groupdict()
    return {
        "subject": parts["subject"].strip(),
        "verb": parts["verb"].lower(),
        "resource": parts["resource"].strip(),
        "scope": parts["scope"].strip(),
        "conditions": (parts["conditions"] or "").strip() or None,
    }


def split_statements(text):
    """Split a policy document into statement strings, dropping blanks and comments."""
    statements = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        statements.append(line)
    return statements


def _finding(index, severity, rule, message):
    return {"index": index, "severity": severity, "rule": rule, "message": message}


def check_statement(index, statement):
    """Return findings for one parsed statement."""
    findings = []
    subject = statement["subject"].lower()
    verb = statement["verb"]
    resource = statement["resource"].lower()
    scope = statement["scope"].lower()
    conditions = statement["conditions"]

    if verb not in VERBS:
        findings.append(_finding(index, "critical", "unknown-verb", "unknown verb %r; expected one of %s" % (verb, ", ".join(VERBS))))

    if subject in ("any-user", "any-group"):
        findings.append(_finding(index, "high", "wildcard-subject", "subject %r lets every principal in the tenancy use this grant" % statement["subject"]))

    if verb == "manage" and resource == "all-resources":
        findings.append(_finding(index, "critical", "manage-all-resources", "manage all-resources grants every permission on every resource in scope"))

    if scope == "tenancy":
        findings.append(_finding(index, "high", "tenancy-scope", "scope is the whole tenancy; scope the grant to a compartment"))
        if conditions is None:
            findings.append(_finding(index, "medium", "no-conditions", "tenancy-wide statement without a where clause has no request-level restriction"))

    if "*" in resource:
        findings.append(_finding(index, "high", "wildcard-resource", "resource type %r contains a wildcard" % statement["resource"]))

    if verb == "manage" and resource.endswith("-family") is False and resource not in ("all-resources",) and conditions is None:
        findings.append(_finding(index, "low", "manage-without-conditions", "manage on %r has no conditions; consider use/read plus a where clause" % statement["resource"]))

    if conditions is not None and "request.principal" in conditions.lower():
        findings.append(_finding(index, "low", "principal-condition", "condition on request.principal is rarely what you want; check the group instead"))

    return findings


def lint(text):
    """Lint a policy document. Returns a result dict."""
    findings = []
    parsed = []
    for index, raw in enumerate(split_statements(text)):
        try:
            statement = parse_statement(raw)
        except ValueError as exc:
            findings.append(_finding(index, "critical", "parse-error", str(exc)))
            continue
        parsed.append(statement)
        findings.extend(check_statement(index, statement))

    seen = {}
    for index, statement in enumerate(parsed):
        key = (statement["subject"], statement["verb"], statement["resource"], statement["scope"], statement["conditions"])
        if key in seen:
            findings.append(_finding(index, "low", "duplicate", "duplicates the statement at line group %d" % seen[key]))
        else:
            seen[key] = index

    worst = None
    for finding in findings:
        if worst is None or SEVERITIES.index(finding["severity"]) > SEVERITIES.index(worst):
            worst = finding["severity"]

    blocking = [f for f in findings if f["severity"] in ("critical", "high")]
    return {
        "statements": len(parsed),
        "findings": findings,
        "worst": worst,
        "passed": not blocking,
    }


def lint_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return lint(handle.read())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m policy_lint.lint <policy-file> [--json]", file=sys.stderr)
        return 2
    path = argv[0]
    as_json = "--json" in argv
    result = lint_file(path)
    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("%d statements, worst severity: %s, %s" % (
            result["statements"], result["worst"] or "none", "PASS" if result["passed"] else "FAIL"))
        for finding in result["findings"]:
            print("  [%s] %s: %s" % (finding["severity"], finding["rule"], finding["message"]))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
