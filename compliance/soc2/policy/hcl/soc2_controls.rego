# compliance/soc2/policy/hcl/soc2_controls.rego
package main

import rego.v1

# conftest wraps each HCL block body in a one-element list; older parsers emit the
# object directly. Accept both.
hcl_body(block) := block if is_object(block)

hcl_body(block) := block[0] if {
    is_array(block)
    count(block) > 0
}

as_list(value) := value if is_array(value)

as_list(value) := [value] if not is_array(value)

# SOC2 CC6.1 - Logical access security: No public access to storage
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_s3_bucket"], {})
    hcl_body(raw).acl == "public-read"
    msg := sprintf("[SOC2-CC6.1] S3 bucket '%s' must not have public read access", [name])
}

# SOC2 CC6.6 - Encryption of data at rest
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    not hcl_body(raw).storage_encrypted
    msg := sprintf("[SOC2-CC6.6] RDS instance '%s' must encrypt data at rest", [name])
}

# SOC2 CC7.2 - System monitoring: CloudTrail must be enabled
deny contains msg if {
    not input.Resources # CloudFormation input is handled by the cloudformation policy
    not input.resource.aws_cloudtrail
    msg := "[SOC2-CC7.2] CloudTrail must be enabled for audit logging"
}
