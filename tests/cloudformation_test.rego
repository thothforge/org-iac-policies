# Unit tests for the CloudFormation policies. Run: opa test <policies> tests/
package main

import rego.v1

test_cfn_region_denied_for_any_resource_type if {
    msgs := deny with input as {"Resources": {"Db": {
        "Type": "AWS::RDS::DBInstance",
        "Properties": {"AvailabilityZone": "ap-south-1a"},
    }}}
    count({m | some m in msgs; contains(m, "ap-south-1")}) == 1
}

test_cfn_region_local_zone_resolves_to_parent_region if {
    msgs := deny with input as {"Resources": {"I": {
        "Type": "AWS::EC2::Instance",
        "Properties": {"AvailabilityZone": "us-east-1-bos-1a"},
    }}}
    count({m | some m in msgs; contains(m, "not allowed")}) == 0
}

test_cfn_region_intrinsic_az_is_skipped if {
    msgs := deny with input as {"Resources": {"I": {
        "Type": "AWS::EC2::Instance",
        "Properties": {"AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}},
    }}}
    count({m | some m in msgs; contains(m, "not allowed")}) == 0
}

test_cfn_iam_string_action_wildcard if {
    msgs := deny with input as {"Resources": {"P": {
        "Type": "AWS::IAM::ManagedPolicy",
        "Properties": {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b"}]}},
    }}}
    "IAM policy 'P (AWS::IAM::ManagedPolicy)' must not use wildcard (*) actions" in msgs
}

test_cfn_iam_single_statement_object_wildcard_resource if {
    msgs := deny with input as {"Resources": {"P": {
        "Type": "AWS::IAM::Policy",
        "Properties": {"PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}},
    }}}
    "IAM policy 'P (AWS::IAM::Policy)' must not use wildcard (*) resources" in msgs
}

test_cfn_iam_role_inline_policy if {
    msgs := deny with input as {"Resources": {"R": {
        "Type": "AWS::IAM::Role",
        "Properties": {"Policies": [{"PolicyName": "x", "PolicyDocument": {"Statement": [
            {"Effect": "Allow", "Action": ["*"], "Resource": "*"},
        ]}}]},
    }}}
    "IAM policy 'R (AWS::IAM::Role inline policy)' must not use wildcard (*) actions" in msgs
}

test_cfn_iam_assume_role_trust_policy_is_not_an_inline_policy if {
    msgs := deny with input as {"Resources": {"R": {
        "Type": "AWS::IAM::Role",
        "Properties": {"AssumeRolePolicyDocument": {"Statement": [
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "lambda.amazonaws.com"}},
        ]}},
    }}}
    count({m | some m in msgs; contains(m, "wildcard")}) == 0
}

test_cfn_vpc_flow_log_per_vpc if {
    msgs := deny with input as {"Resources": {
        "A": {"Type": "AWS::EC2::VPC", "Properties": {}},
        "B": {"Type": "AWS::EC2::VPC", "Properties": {}},
        "FL": {"Type": "AWS::EC2::FlowLog", "Properties": {"ResourceId": {"Ref": "A"}}},
    }}
    "VPC 'B' must have flow logs enabled" in msgs
    not "VPC 'A' must have flow logs enabled" in msgs
}

# The CloudTrail check must only fire for the input format it understands.
test_cfn_cloudtrail_rule_ignores_hcl_input if {
    msgs := deny with input as {"resource": {"aws_cloudtrail": {"t": [{}]}}}
    not "[SOC2-CC7.2] CloudTrail must be enabled for audit logging" in msgs
}

test_cfn_cloudtrail_missing_denied if {
    msgs := deny with input as {"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": {}}}}
    "[SOC2-CC7.2] CloudTrail must be enabled for audit logging" in msgs
}
