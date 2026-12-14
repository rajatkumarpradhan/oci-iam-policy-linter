# Linter rules

Every rule maps to a way an IAM policy quietly grants more access than a
reviewer would sign off on.

| Rule | Severity | What it catches |
| --- | --- | --- |
| `parse-error` | critical | A line that is not a valid `Allow ... to ... in ...` statement. It will not compile in OCI either, but it hides the intent. |
| `unknown-verb` | critical | A verb outside inspect / read / use / manage. Usually a typo that silently becomes a policy that does nothing, or a copy-paste from another cloud. |
| `manage-all-resources` | critical | `manage all-resources`. Every permission on every resource type in scope. |
| `wildcard-subject` | high | `any-user` or `any-group` as the subject. Any principal in the tenancy inherits the grant. |
| `wildcard-resource` | high | A resource type containing `*`, which broadens the grant beyond the type you meant. |
| `tenancy-scope` | high | `in tenancy`. Scope the grant to a compartment instead. |
| `no-conditions` | medium | A tenancy-wide statement with no `where` clause, so nothing restricts the request. |
| `manage-without-conditions` | low | `manage` on a single resource type with no conditions; `use` plus a condition is usually enough. |
| `principal-condition` | low | A condition on `request.principal`. It is almost never what the author meant; use a group instead. |
| `duplicate` | low | Two identical statements. Harmless, but it hides drift. |

`passed` is false when any critical or high finding is present. Low and medium
findings are reported without failing the run, so the linter can gate CI on the
dangerous classes without blocking on style.
