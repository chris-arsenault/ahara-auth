terraform {
  required_version = ">= 1.12"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    # CIMD policies: hashicorp/aws has no resource for them.
    awscc = {
      source  = "hashicorp/awscc"
      version = ">= 1.111.0"
    }
  }

  backend "s3" {
    region       = "us-east-1"
    key          = "projects/ahara-auth.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = local.aws_region

  default_tags {
    tags = local.default_tags
  }
}

provider "awscc" {
  region = local.aws_region
}

data "aws_caller_identity" "current" {}
