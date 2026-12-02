# layers/security/policy/cloudformation/iam.rego
package main

import rego.v1

# Action and Resource may be a string or a list in IAM documents.
cfn_as_list(value) := value if is_array(value)

cfn_as_list(value) := [value] if not is_array(value)


# Statements from standalone policies and from inline Policies on roles, users and groups.
cfn_iam_statements contains item if {
    some name, resource in input.Resources
    resource.Type in {"AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"}
    some statement in cfn_as_list(resource.Properties.PolicyDocument.Statement)
    item := {"source": sprintf("%s (%s)", [name, resource.Type]), "statement": statement}
}

cfn_iam_statements contains item if {
    some name, resource in input.Resources
    resource.Type in {"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"}
    some policy in cfn_as_list(object.get(resource.Properties, "Policies", []))
    some statement in cfn_as_list(policy.PolicyDocument.Statement)
    item := {"source": sprintf("%s (%s inline policy)", [name, resource.Type]), "statement": statement}
}

cfn_actions(statement) := {a | some a in cfn_as_list(object.get(statement, "Action", []))}

cfn_resources(statement) := {r | some r in cfn_as_list(object.get(statement, "Resource", []))}

# No wildcard actions
deny contains msg if {
    some item in cfn_iam_statements
    item.statement.Effect == "Allow"
    "*" in cfn_actions(item.statement)
    msg := sprintf("IAM policy '%s' must not use wildcard (*) actions", [item.source])
}

# No wildcard resources, except for sts:AssumeRole only
deny contains msg if {
    some item in cfn_iam_statements
    item.statement.Effect == "Allow"
    "*" in cfn_resources(item.statement)
    some action in cfn_actions(item.statement)
    action != "sts:AssumeRole"
    msg := sprintf("IAM policy '%s' must not use wildcard (*) resources", [item.source])
}

# Service-wide wildcards such as "s3:*" are broad but not always wrong.
warn contains msg if {
    some item in cfn_iam_statements
    item.statement.Effect == "Allow"
    some action in cfn_actions(item.statement)
    endswith(action, ":*")
    msg := sprintf("IAM policy '%s' grants service-wide wildcard '%s'", [item.source, action])
}

# IAM roles must have a permissions boundary
warn contains msg if {
    some name, resource in input.Resources
    resource.Type == "AWS::IAM::Role"
    not resource.Properties.PermissionsBoundary
    msg := sprintf("IAM role '%s' should have a permissions boundary attached", [name])
}
