# Unit tests for the HCL policies. Fixtures mirror `conftest parse` output, where
# each block body is wrapped in a one-element list. Run: opa test <policies> tests/
package main

import rego.v1

# ── regions ─────────────────────────────────────────────────────────────────

test_hcl_region_denied_for_list_of_providers if {
    msgs := deny with input as {"provider": {"aws": [
        {"region": "us-east-1"},
        {"region": "ap-south-1", "alias": "dr"},
    ]}}
    count({m | some m in msgs; contains(m, "ap-south-1")}) == 1
    count({m | some m in msgs; contains(m, "us-east-1 ")}) == 0
}

test_hcl_region_denied_for_single_provider_object if {
    msgs := deny with input as {"provider": {"aws": {"region": "sa-east-1"}}}
    count({m | some m in msgs; contains(m, "sa-east-1")}) == 1
}

test_hcl_region_variable_is_skipped if {
    msgs := deny with input as {"provider": {"aws": [{"region": "${var.region}"}]}}
    count({m | some m in msgs; contains(m, "region")}) == 0
}

test_hcl_region_config_override if {
    msgs := deny with input as {"provider": {"aws": [{"region": "ap-south-1"}]}}
        with data.config as {"allowed_regions": ["ap-south-1"]}
    count({m | some m in msgs; contains(m, "ap-south-1")}) == 0
}

# ── iam ─────────────────────────────────────────────────────────────────────

test_hcl_iam_wildcard_action_in_heredoc_policy if {
    msgs := deny with input as {"resource": {"aws_iam_role_policy": {"p": [{
        "role": "r",
        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"arn:aws:s3:::b\"}]}",
    }]}}}
    "IAM policy 'aws_iam_role_policy.p' must not use wildcard (*) actions" in msgs
}

test_hcl_iam_string_action_and_wildcard_resource if {
    msgs := deny with input as {"resource": {"aws_iam_policy": {"p": [{
        "policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}}",
    }]}}}
    "IAM policy 'aws_iam_policy.p' must not use wildcard (*) resources" in msgs
}

test_hcl_iam_assume_role_with_wildcard_resource_allowed if {
    msgs := deny with input as {"resource": {"aws_iam_policy": {"p": [{
        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"*\"}]}",
    }]}}}
    count({m | some m in msgs; contains(m, "wildcard")}) == 0
}

test_hcl_iam_policy_document_data_source if {
    msgs := deny with input as {"data": {"aws_iam_policy_document": {"d": [{"statement": [
        {"effect": "Allow", "actions": ["*"], "resources": ["arn:aws:s3:::b"]},
    ]}]}}}
    "IAM policy 'data.aws_iam_policy_document.d' must not use wildcard (*) actions" in msgs
}

test_hcl_iam_policy_document_deny_effect_ignored if {
    msgs := deny with input as {"data": {"aws_iam_policy_document": {"d": [{"statement": [
        {"effect": "Deny", "actions": ["*"], "resources": ["*"]},
    ]}]}}}
    count({m | some m in msgs; contains(m, "wildcard")}) == 0
}

test_hcl_iam_role_inline_policy if {
    msgs := deny with input as {"resource": {"aws_iam_role": {"r": [{"inline_policy": [{
        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*\"],\"Resource\":\"*\"}]}",
    }]}]}}}
    "IAM policy 'aws_iam_role.r (inline_policy)' must not use wildcard (*) actions" in msgs
}

test_hcl_iam_jsonencode_text_is_scanned if {
    msgs := deny with input as {"resource": {"aws_iam_policy": {"p": [{
        "policy": "${jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = \"*\" }] })}",
    }]}}}
    "IAM policy 'aws_iam_policy.p' must not use wildcard (*) actions (found in jsonencode)" in msgs
}

test_hcl_iam_jsonencode_least_privilege_passes if {
    msgs := deny with input as {"resource": {"aws_iam_policy": {"p": [{
        "policy": "${jsonencode({ Statement = [{ Effect = \"Allow\", Action = [\"s3:GetObject\"], Resource = \"arn:aws:s3:::b/*\" }] })}",
    }]}}}
    count({m | some m in msgs; contains(m, "jsonencode")}) == 0
}

test_hcl_iam_service_wildcard_warns if {
    msgs := warn with input as {"resource": {"aws_iam_policy": {"p": [{
        "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"arn:aws:s3:::b\"}]}",
    }]}}}
    "IAM policy 'aws_iam_policy.p' grants service-wide wildcard 's3:*'" in msgs
}

# ── networking ──────────────────────────────────────────────────────────────

test_hcl_vpc_flow_log_is_checked_per_vpc if {
    msgs := deny with input as {"resource": {
        "aws_vpc": {"main": [{"cidr_block": "10.0.0.0/16"}], "other": [{"cidr_block": "10.1.0.0/16"}]},
        "aws_flow_log": {"main": [{"vpc_id": "${aws_vpc.main.id}"}]},
    }}
    "VPC 'other' must have flow logs enabled" in msgs
    not "VPC 'main' must have flow logs enabled" in msgs
}

test_hcl_vpc_flow_log_for_indexed_vpc if {
    msgs := deny with input as {"resource": {
        "aws_vpc": {"main": [{"cidr_block": "10.0.0.0/16"}]},
        "aws_flow_log": {"main": [{"vpc_id": "${aws_vpc.main[0].id}"}]},
    }}
    not "VPC 'main' must have flow logs enabled" in msgs
}

test_hcl_vpc_name_prefix_does_not_match_other_vpc if {
    msgs := deny with input as {"resource": {
        "aws_vpc": {"app": [{"cidr_block": "10.0.0.0/16"}]},
        "aws_flow_log": {"x": [{"vpc_id": "${aws_vpc.app_extra.id}"}]},
    }}
    "VPC 'app' must have flow logs enabled" in msgs
}

test_hcl_sg_rule_open_to_world_all_ports if {
    msgs := deny with input as {"resource": {"aws_security_group_rule": {"r": [{
        "type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "from_port": 0, "to_port": 65535, "protocol": "tcp",
    }]}}}
    "Security group rule 'aws_security_group_rule.r' allows unrestricted ingress (0.0.0.0/0 all ports)" in msgs
}

test_hcl_sg_inline_ingress_all_protocols if {
    msgs := deny with input as {"resource": {"aws_security_group": {"sg": [{"ingress": [{
        "cidr_blocks": ["0.0.0.0/0"], "from_port": 0, "to_port": 0, "protocol": "-1",
    }]}]}}}
    "Security group rule 'aws_security_group.sg' allows unrestricted ingress (0.0.0.0/0 all ports)" in msgs
}

test_hcl_sg_vpc_ingress_rule_ipv6 if {
    msgs := deny with input as {"resource": {"aws_vpc_security_group_ingress_rule": {"r": [{
        "cidr_ipv6": "::/0", "ip_protocol": "-1",
    }]}}}
    "Security group rule 'aws_vpc_security_group_ingress_rule.r' allows unrestricted ingress (0.0.0.0/0 all ports)" in msgs
}

test_hcl_sg_https_from_world_is_allowed if {
    msgs := deny with input as {"resource": {"aws_security_group_rule": {"r": [{
        "type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "from_port": 443, "to_port": 443, "protocol": "tcp",
    }]}}}
    count({m | some m in msgs; contains(m, "unrestricted")}) == 0
}

test_hcl_prod_subnet_must_not_map_public_ip if {
    msgs := deny with input as {"resource": {"aws_subnet": {"prd_pub": [{"map_public_ip_on_launch": true}]}}}
    "Subnet 'prd_pub' must not map public IPs in production" in msgs
}

# ── encryption ──────────────────────────────────────────────────────────────

test_hcl_s3_without_encryption_denied if {
    msgs := deny with input as {"resource": {"aws_s3_bucket": {"b": [{"bucket": "x"}]}}}
    "S3 bucket 'b' must have server-side encryption enabled" in msgs
}

test_hcl_s3_with_separate_encryption_resource_passes if {
    msgs := deny with input as {"resource": {
        "aws_s3_bucket": {"b": [{"bucket": "x"}]},
        "aws_s3_bucket_server_side_encryption_configuration": {"b": [{"bucket": "${aws_s3_bucket.b.id}"}]},
    }}
    not "S3 bucket 'b' must have server-side encryption enabled" in msgs
}

test_hcl_s3_encryption_for_other_bucket_does_not_count if {
    msgs := deny with input as {"resource": {
        "aws_s3_bucket": {"b": [{"bucket": "x"}], "c": [{"bucket": "y"}]},
        "aws_s3_bucket_server_side_encryption_configuration": {"c": [{"bucket": "${aws_s3_bucket.c.id}"}]},
    }}
    "S3 bucket 'b' must have server-side encryption enabled" in msgs
    not "S3 bucket 'c' must have server-side encryption enabled" in msgs
}

test_hcl_rds_and_ebs_encryption if {
    msgs := deny with input as {"resource": {
        "aws_db_instance": {"d": [{"storage_encrypted": false}], "ok": [{"storage_encrypted": true}]},
        "aws_ebs_volume": {"v": [{"size": 10}]},
    }}
    "RDS instance 'd' must have storage encryption enabled" in msgs
    "EBS volume 'v' must be encrypted" in msgs
    not "RDS instance 'ok' must have storage encryption enabled" in msgs
}

# ── tagging ─────────────────────────────────────────────────────────────────

test_hcl_missing_required_tags_denied if {
    msgs := deny with input as {"resource": {"aws_vpc": {"main": [{"tags": {"Environment": "dev"}}]}}}
    count({m | some m in msgs; startswith(m, "aws_vpc.main is missing required tags")}) == 1
}

test_hcl_untagged_taggable_resource_denied if {
    msgs := deny with input as {"resource": {"aws_vpc": {"main": [{"cidr_block": "10.0.0.0/16"}]}}}
    count({m | some m in msgs; startswith(m, "aws_vpc.main is missing required tags")}) == 1
}

test_hcl_fully_tagged_resource_passes if {
    msgs := deny with input as {"resource": {"aws_vpc": {"main": [{"tags": {
        "Environment": "dev", "Owner": "o", "CostCenter": "c", "ManagedBy": "thothctl",
    }}]}}}
    count({m | some m in msgs; contains(m, "missing required tags")}) == 0
}

test_hcl_tags_from_expression_are_skipped if {
    msgs := deny with input as {"resource": {"aws_vpc": {"main": [{"tags": "${merge(local.tags, {})}"}]}}}
    count({m | some m in msgs; contains(m, "missing required tags")}) == 0
}

test_hcl_non_taggable_resource_is_skipped if {
    msgs := deny with input as {"resource": {"aws_security_group_rule": {"r": [{"type": "ingress"}]}}}
    count({m | some m in msgs; contains(m, "missing required tags")}) == 0
}

test_hcl_required_tags_config_override if {
    msgs := deny with input as {"resource": {"aws_vpc": {"main": [{"tags": {"Team": "x"}}]}}}
        with data.config as {"required_tags": ["Team"]}
    count({m | some m in msgs; contains(m, "missing required tags")}) == 0
}

# ── workloads / domains / compliance ────────────────────────────────────────

test_hcl_rds_prod_requires_multi_az_and_private if {
    msgs := deny with input as {"resource": {"aws_db_instance": {"prd_db": [{
        "multi_az": false, "publicly_accessible": true, "backup_retention_period": 1, "storage_encrypted": true,
    }]}}}
    "RDS instance 'prd_db' must have Multi-AZ enabled in production" in msgs
    "RDS instance 'prd_db' must not be publicly accessible" in msgs
    count({m | some m in msgs; contains(m, "backup retention")}) == 1
}

test_hcl_lambda_without_timeout_warns if {
    msgs := warn with input as {"resource": {"aws_lambda_function": {"f": [{"runtime": "python3.12"}]}}}
    "Lambda 'f' should have an explicit timeout configured" in msgs
    "Lambda 'f' should have a dead letter queue configured" in msgs
}

test_hcl_lambda_configured_does_not_warn if {
    msgs := warn with input as {"resource": {"aws_lambda_function": {"f": [{
        "timeout": 30, "dead_letter_config": [{"target_arn": "arn"}],
    }]}}}
    count({m | some m in msgs; startswith(m, "Lambda")}) == 0
}

test_hcl_ecs_root_and_no_logging_from_json_string if {
    msgs := deny with input as {"resource": {"aws_ecs_task_definition": {"t": [{
        "container_definitions": "[{\"name\":\"a\",\"user\":\"root\"}]",
    }]}}}
    "ECS task 't' must not run containers as root" in msgs
    "ECS task 't' container must have logging configured" in msgs
}

test_hcl_ecs_jsonencode_is_scanned if {
    msgs := deny with input as {"resource": {"aws_ecs_task_definition": {"t": [{
        "container_definitions": "${jsonencode([{ name = \"a\", user = \"root\" }])}",
    }]}}}
    "ECS task 't' must not run containers as root (found in jsonencode)" in msgs
    "ECS task 't' container must have logging configured (found in jsonencode)" in msgs
}

test_hcl_ecs_compliant_task_passes if {
    msgs := deny with input as {"resource": {"aws_ecs_task_definition": {"t": [{
        "container_definitions": "[{\"name\":\"a\",\"user\":\"app\",\"logConfiguration\":{}}]",
    }]}}}
    count({m | some m in msgs; startswith(m, "ECS task")}) == 0
}

test_hcl_fintech_requires_kms if {
    msgs := deny with input as {"resource": {"aws_s3_bucket_server_side_encryption_configuration": {"b": [{"rule": [{
        "apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}],
    }]}]}}}
    "Fintech: S3 bucket encryption 'b' must use KMS (CMK), not AES-256" in msgs
}

test_hcl_fintech_kms_passes if {
    msgs := deny with input as {"resource": {"aws_s3_bucket_server_side_encryption_configuration": {"b": [{"rule": [{
        "apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}],
    }]}]}}}
    count({m | some m in msgs; startswith(m, "Fintech")}) == 0
}

test_hcl_module_must_pin_github_ref if {
    msgs := deny with input as {"module": {
        "bad": [{"source": "git::https://github.com/o/r.git"}],
        "good": [{"source": "git::https://github.com/o/r.git?ref=v1.2.3"}],
    }}
    "Module 'bad' must pin an exact version (use ?ref=vX.Y.Z)" in msgs
    not "Module 'good' must pin an exact version (use ?ref=vX.Y.Z)" in msgs
}

test_hcl_soc2_public_bucket_and_unencrypted_rds if {
    msgs := deny with input as {"resource": {
        "aws_s3_bucket": {"b": [{"acl": "public-read"}]},
        "aws_db_instance": {"d": [{"engine": "postgres"}]},
        "aws_cloudtrail": {"t": [{}]},
    }}
    "[SOC2-CC6.1] S3 bucket 'b' must not have public read access" in msgs
    "[SOC2-CC6.6] RDS instance 'd' must encrypt data at rest" in msgs
    not "[SOC2-CC7.2] CloudTrail must be enabled for audit logging" in msgs
}

# Older parsers emit the block body directly instead of a one-element list.
test_hcl_object_shaped_blocks_are_accepted if {
    msgs := deny with input as {"resource": {"aws_ebs_volume": {"v": {"size": 10}}}}
    "EBS volume 'v' must be encrypted" in msgs
}

# Every policy file is loaded in one package. This fails if any two files define
# conflicting complete rules, which would otherwise surface only at scan time.
test_all_policies_load_together_on_empty_input if {
    msgs := deny with input as {}
    msgs == {"[SOC2-CC7.2] CloudTrail must be enabled for audit logging"}
}
