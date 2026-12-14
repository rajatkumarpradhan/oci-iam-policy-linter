mock_provider "oci" {}

variables {
  tenancy_ocid = "ocid1.tenancy.oc1..tftestplaceholder"
}

run "shipped_policy_is_least_privilege" {
  command = apply

  assert {
    condition     = output.review_surface.statement_count == 2
    error_message = "Expected the two shipped statements."
  }

  assert {
    condition     = output.review_surface.has_manage_all == false
    error_message = "No statement may grant manage all-resources."
  }

  assert {
    condition     = output.review_surface.has_tenancy == false
    error_message = "No statement may be scoped to the whole tenancy."
  }

  assert {
    condition     = output.review_surface.has_any_user == false
    error_message = "No statement may target any-user."
  }

  assert {
    condition     = output.review_surface.every_scoped == true
    error_message = "Every statement must be scoped to a compartment."
  }
}

run "rejects_an_empty_statement_list" {
  command = plan

  variables {
    statements = []
  }

  expect_failures = [var.statements]
}
