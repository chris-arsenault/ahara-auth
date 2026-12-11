locals {
  aws_region = "us-east-1"
  prefix     = "ahara-auth"

  default_tags = {
    Project   = "ahara-auth"
    ManagedBy = "terraform"
  }
}
