# domains/fintech/policy/hcl/data.rego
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

# Fintech: data stores must use KMS (CMK), not AES-256. Algorithms are collected
# from the inline block (legacy) and from the standalone encryption resource.
sse_algorithms(body) := {algorithm |
    some sse in as_list(object.get(body, "server_side_encryption_configuration", []))
    some rule in as_list(object.get(sse, "rule", []))
    some sse_default in as_list(object.get(rule, "apply_server_side_encryption_by_default", []))
    algorithm := sse_default.sse_algorithm
}

deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_s3_bucket"], {})
    some algorithm in sse_algorithms(hcl_body(raw))
    algorithm != "aws:kms"
    msg := sprintf("Fintech: S3 bucket '%s' must use KMS (CMK) encryption, not AES-256", [name])
}

deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_s3_bucket_server_side_encryption_configuration"], {})
    body := hcl_body(raw)
    some rule in as_list(object.get(body, "rule", []))
    some sse_default in as_list(object.get(rule, "apply_server_side_encryption_by_default", []))
    sse_default.sse_algorithm != "aws:kms"
    msg := sprintf("Fintech: S3 bucket encryption '%s' must use KMS (CMK), not AES-256", [name])
}

# An S3 ARN carries no region, so the destination region cannot be read from
# the configuration. Flag every replication for manual confirmation.
warn contains msg if {
    some name, _ in object.get(input, ["resource", "aws_s3_bucket_replication_configuration"], {})
    msg := sprintf("Fintech: confirm the replication destination for '%s' is in an approved US region", [name])
}
