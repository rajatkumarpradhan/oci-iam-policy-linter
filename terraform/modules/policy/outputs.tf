output "compartment_id" {
  value = oci_identity_compartment.this.id
}

output "policy_id" {
  value = oci_identity_policy.this.id
}

output "review_surface" {
  value = {
    statement_count = length(oci_identity_policy.this.statements)
    statements      = oci_identity_policy.this.statements
    has_manage_all  = anytrue([for s in oci_identity_policy.this.statements : can(regex("manage all-resources", s))])
    has_tenancy     = anytrue([for s in oci_identity_policy.this.statements : can(regex("in tenancy$", s))])
    has_any_user    = anytrue([for s in oci_identity_policy.this.statements : can(regex("^Allow any-user", s))])
    every_scoped    = alltrue([for s in oci_identity_policy.this.statements : can(regex("in compartment ", s))])
  }
}
