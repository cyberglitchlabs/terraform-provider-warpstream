resource "warpstream_virtual_cluster" "xxx" {
  name = "vcn_xxx"
  tier = "dev"
}

resource "warpstream_virtual_cluster_credentials" "test" {
  name               = "ccn_test"
  virtual_cluster_id = warpstream_virtual_cluster.xxx.id
}

output "vcc_test_username" {
  value = resource.warpstream_virtual_cluster_credentials.test.username
}

# terraform output -raw vcc_test_password
output "vcc_test_password" {
  value     = resource.warpstream_virtual_cluster_credentials.test.password
  sensitive = true
}

# Takes an optional password field to assign a specific password to the new credentials instead of a random string.
# This is useful when migrating credentials from another WarpStream virtual cluster or from another data streaming platform.
resource "warpstream_virtual_cluster_credentials" "test-imported" {
  name               = "ccn_test_imported"
  password           = "S3cureP@ssw0rd!"
  virtual_cluster_id = warpstream_virtual_cluster.xxx.id
}

# password_wo requires Terraform 1.11+. Use an ephemeral variable, not merely a sensitive
# one: a sensitive variable is still written to a saved plan file. Terraform's
# TF_LOG_SDK_PROTO_DATA_DIR debug mode still records the apply-time configuration, including
# write-only values, to files on disk in plaintext.
#
# Removing the password_wo/password_wo_version pair replaces the credentials and downgrades
# them back to a WarpStream-generated password that IS persisted to state. Deleting a plain
# `password` argument does not remove it from state at all.
variable "credentials_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warpstream_virtual_cluster_credentials" "test-write-only" {
  name                = "ccn_test_write_only"
  virtual_cluster_id  = warpstream_virtual_cluster.xxx.id
  password_wo         = var.credentials_password
  password_wo_version = 1
}
