# shared/policy/hcl/tagging.rego
package main

import rego.v1

# Required tags loaded from config.yaml via data.config.required_tags
default_required_tags := {"Environment", "Owner", "CostCenter", "ManagedBy"}

required_tags := {t | some t in data.config.required_tags} if {
    data.config.required_tags
}

required_tags := default_required_tags if {
    not data.config.required_tags
}

# Resource types that cannot carry tags; they are skipped.
non_taggable_prefixes := {
    "aws_iam_role_policy",
    "aws_iam_policy_attachment",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
    "aws_s3_bucket_",
    "aws_security_group_rule",
    "aws_vpc_security_group_",
    "aws_route",
    "aws_network_acl_rule",
    "aws_lambda_permission",
    "aws_cloudwatch_log_stream",
    "aws_kms_alias",
    "aws_ssm_parameter_",
    "null_resource",
    "random_",
    "terraform_data",
}

taggable(type) if {
    startswith(type, "aws_")
    not is_non_taggable(type)
}

is_non_taggable(type) if {
    some prefix in non_taggable_prefixes
    startswith(type, prefix)
}

# conftest wraps each HCL block body in a one-element list; older parsers emit the
# object directly. Accept both.
hcl_body(block) := block if is_object(block)

hcl_body(block) := block[0] if {
    is_array(block)
    count(block) > 0
}

as_list(value) := value if is_array(value)

as_list(value) := [value] if not is_array(value)

# Tags built from an expression (merge(), local.tags) cannot be evaluated
# statically and are skipped instead of reported as missing.
resource_tags(body) := tags if {
    tags := body.tags
    is_object(tags)
}

resource_tags(body) := {} if not body.tags

deny contains msg if {
    some type, instances in input.resource
    taggable(type)
    some name, raw in instances
    tags := resource_tags(hcl_body(raw))
    missing := required_tags - {key | some key, _ in tags}
    count(missing) > 0
    msg := sprintf("%s.%s is missing required tags: %v", [type, name, missing])
}

# Recommended tags (warn only, not deny)
warn contains msg if {
    data.config.recommended_tags
    some type, instances in input.resource
    taggable(type)
    some name, raw in instances
    tags := resource_tags(hcl_body(raw))
    recommended := {t | some t in data.config.recommended_tags}
    missing := recommended - {key | some key, _ in tags}
    count(missing) > 0
    msg := sprintf("%s.%s is missing recommended tags: %v", [type, name, missing])
}
