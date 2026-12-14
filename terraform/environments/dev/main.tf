module "policy" {
  source = "../../modules/policy"

  tenancy_ocid = var.tenancy_ocid
  statements   = var.statements
}
