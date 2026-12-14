# oci-iam-policy-linter

A static linter for OCI IAM policy statements, plus the Terraform that ships a
compartment and its policy. The linter reads policy text, parses each
`Allow <subject> to <verb> <resource> in <scope> [where ...]` statement, and
reports the ones that grant more access than a least-privilege review would
accept. Terraform ships the reviewed statements and a `terraform test` suite
asserts the shipped policy stays inside those bounds.

## What is in here

```
policy_lint/lint.py                     parser, rules and CLI (stdlib only)
samples/policy.txt                      sample document with deliberate problems
tests/test_lint.py                      22 unittest cases
terraform/modules/policy/               compartment + policy from a statement list
terraform/environments/dev/             dev wiring and providers
terraform/environments/dev/tests/       terraform test asserting the policy shape
docs/linter-rules.md                    every rule, its severity and why it exists
.github/workflows/ci.yml                CI: terraform + python 3.10/3.11/3.12
```

## Running it

```bash
python3 -m unittest discover -s tests -v
python3 -m policy_lint.lint samples/policy.txt          # human output, exit 1 on critical/high
python3 -m policy_lint.lint samples/policy.txt --json   # machine output
```

Terraform (1.6+ for `terraform test`):

```bash
cd terraform/environments/dev
terraform init -backend=false
terraform validate
terraform test
```

To plan against a real tenancy, copy `terraform.tfvars.example` to
`terraform.tfvars` and fill in your own tenancy OCID; credentials come from the
provider's normal environment variables. `terraform.tfvars` is gitignored.

## What the linter reports

Ten rules across four severities: parse errors, unknown verbs,
`manage all-resources`, `any-user`/`any-group` subjects, wildcard resource
types, tenancy-wide scope, tenancy grants without a `where` clause, `manage`
without conditions, `request.principal` conditions, and duplicates. Full table
with rationale in `docs/linter-rules.md`.

A document passes when it has no critical or high findings; low and medium
findings are reported without failing, so CI gates on the dangerous classes.

Example on the bundled sample:

```
$ python3 -m policy_lint.lint samples/policy.txt
5 statements, worst severity: critical, FAIL
  [critical] manage-all-resources: manage all-resources grants every permission on every resource in scope
  [high] tenancy-scope: scope is the whole tenancy; scope the grant to a compartment
  [high] wildcard-subject: subject 'any-user' lets every principal in the tenancy use this grant
  ...
```

## Design notes

- The linter is a text linter, not an IAM simulator. It cannot know whether a
  group exists or whether a compartment OCID is real; it judges the statement
  as written.
- `passed` deliberately ignores low and medium findings. A policy that uses
  `manage` on one resource type with no conditions is worth a comment, not a
  failed build.
- The Terraform module takes the statement list as an input instead of
  generating statements, so the reviewed text and the deployed text are the
  same strings.

## Deployment status

**Not deployed.** Nothing here has been applied to a real tenancy. The
Terraform is validated and its behaviour is asserted with a mocked provider;
the linter and its tests run locally and in CI. No OCI resource was created, no
tenancy credentials are included, and nothing in this repository is an export
from a live tenancy. `samples/policy.txt` is a hand-written sample.

## Tests

- Python: 22 unittest cases covering parsing, each rule, severities and the
  sample document.
- Terraform: 2 `terraform test` runs (one apply with 5 assertions on the
  shipped policy, one plan that expects the empty-statement validation to
  fail).

## License

MIT
