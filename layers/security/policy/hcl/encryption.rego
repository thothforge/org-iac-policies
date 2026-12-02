# layers/security/policy/hcl/encryption.rego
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

# An S3 bucket is encrypted by an inline block (legacy) or by a separate
# aws_s3_bucket_server_side_encryption_configuration that references it.
s3_bucket_encrypted(bucket_name) if {
    raw := input.resource.aws_s3_bucket[bucket_name]
    hcl_body(raw).server_side_encryption_configuration
}

s3_bucket_encrypted(bucket_name) if {
    some _, raw in object.get(input, ["resource", "aws_s3_bucket_server_side_encryption_configuration"], {})
    bucket := hcl_body(raw).bucket
    is_string(bucket)
    pattern := sprintf(`^\$\{aws_s3_bucket\.%s(\[[^\]]*\])?\.(id|bucket)\}$`, [bucket_name])
    regex.match(pattern, bucket)
}

# S3 buckets must have encryption
deny contains msg if {
    some name, _ in object.get(input, ["resource", "aws_s3_bucket"], {})
    not s3_bucket_encrypted(name)
    msg := sprintf("S3 bucket '%s' must have server-side encryption enabled", [name])
}

# RDS instances must have encryption at rest
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    not hcl_body(raw).storage_encrypted
    msg := sprintf("RDS instance '%s' must have storage encryption enabled", [name])
}

# EBS volumes must be encrypted
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_ebs_volume"], {})
    not hcl_body(raw).encrypted
    msg := sprintf("EBS volume '%s' must be encrypted", [name])
}
