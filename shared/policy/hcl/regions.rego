# shared/policy/hcl/regions.rego
package main

import rego.v1

# Allowed regions loaded from config.yaml via data.config.allowed_regions
default_allowed_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

allowed_regions := {r | some r in data.config.allowed_regions} if {
    data.config.allowed_regions
}

allowed_regions := default_allowed_regions if {
    not data.config.allowed_regions
}

# Every AWS provider block counts, including aliased ones. conftest emits a list
# when a provider is declared more than once and an object for a single block.
aws_provider_blocks contains block if {
    aws_blocks := object.get(input, ["provider", "aws"], [])
    is_array(aws_blocks)
    some block in aws_blocks
}

aws_provider_blocks contains aws_blocks if {
    aws_blocks := object.get(input, ["provider", "aws"], [])
    is_object(aws_blocks)
}

# A region is checkable only when it is a literal. "${var.region}" is left to
# plan-time checks.
literal_region(region) if {
    is_string(region)
    not contains(region, "${")
}

deny contains msg if {
    some block in aws_provider_blocks
    region := block.region
    literal_region(region)
    not region in allowed_regions
    alias := object.get(block, "alias", "default")
    msg := sprintf("AWS provider '%s' uses region '%s' which is not allowed. Approved regions: %v", [alias, region, allowed_regions])
}
