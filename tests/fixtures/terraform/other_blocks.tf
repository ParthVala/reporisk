# FAKE fixture: made-up values only.
variable "cidr" {
  default = "10.0.0.0/8"
}

locals {
  name = "fake"
}

provider "aws" {
  region = "us-east-1"
}

module "network" {
  source = "./fake-module"
}
