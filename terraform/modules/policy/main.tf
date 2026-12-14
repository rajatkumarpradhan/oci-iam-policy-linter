resource "oci_identity_compartment" "this" {
  compartment_id = var.tenancy_ocid
  name           = var.name
  description    = "Compartment for the ${var.name} workload"

  freeform_tags = {
    project = "oci-iam-policy-linter"
  }
}

resource "oci_identity_policy" "this" {
  compartment_id = oci_identity_compartment.this.id
  name           = "${var.name}-policy"
  description    = "Least-privilege policy for ${var.name}"
  statements     = var.statements

  freeform_tags = {
    project = "oci-iam-policy-linter"
  }
}
