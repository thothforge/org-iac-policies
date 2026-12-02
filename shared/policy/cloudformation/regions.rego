# shared/policy/cloudformation/regions.rego
package main

import rego.v1

# Prefixed cfn_ so this file can be loaded together with the HCL policies
# without clashing with their rules of the same purpose.
cfn_default_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

cfn_allowed_regions := {r | some r in data.config.allowed_regions} if {
    data.config.allowed_regions
}

cfn_allowed_regions := cfn_default_regions if {
    not data.config.allowed_regions
}

# Any resource that pins a literal Availability Zone is checked, not only EC2.
# The region is the leading "xx-name-N" part, so Local Zones such as
# us-east-1-bos-1a resolve to us-east-1.
deny contains msg if {
    some name, resource in input.Resources
    az := resource.Properties.AvailabilityZone
    is_string(az)
    matches := regex.find_all_string_submatch_n(`^([a-z]{2}(?:-[a-z]+)+-[0-9]+)`, az, 1)
    region := matches[0][1]
    not region in cfn_allowed_regions
    msg := sprintf("Resource '%s' is in region '%s' which is not allowed. Approved: %v", [name, region, cfn_allowed_regions])
}
