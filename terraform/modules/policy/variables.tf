variable "tenancy_ocid" {
  type = string
}

variable "name" {
  type    = string
  default = "app-prod"
}

variable "statements" {
  type        = list(string)
  description = "Policy statements, one per entry. The linter in this repo is the review gate for this list."

  validation {
    condition     = length(var.statements) > 0
    error_message = "Provide at least one policy statement."
  }
}
