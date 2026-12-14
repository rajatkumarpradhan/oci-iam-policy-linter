variable "tenancy_ocid" {
  type = string
}

variable "region" {
  type    = string
  default = "ap-mumbai-1"
}

variable "statements" {
  type = list(string)
  default = [
    "Allow group app-readers to read object-family in compartment app-prod",
    "Allow group app-writers to use object-family in compartment app-prod where request.principal.group.name = 'app-writers'",
  ]

  validation {
    condition     = length(var.statements) > 0
    error_message = "Provide at least one policy statement."
  }
}
