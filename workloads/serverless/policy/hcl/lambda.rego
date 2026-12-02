# workloads/serverless/policy/hcl/lambda.rego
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

# Lambda functions must have a timeout set (not default 3s)
warn contains msg if {
    some name, raw in object.get(input, ["resource", "aws_lambda_function"], {})
    not hcl_body(raw).timeout
    msg := sprintf("Lambda '%s' should have an explicit timeout configured", [name])
}

# Lambda functions must have dead letter queue
warn contains msg if {
    some name, raw in object.get(input, ["resource", "aws_lambda_function"], {})
    not hcl_body(raw).dead_letter_config
    msg := sprintf("Lambda '%s' should have a dead letter queue configured", [name])
}
