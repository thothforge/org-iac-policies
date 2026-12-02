# layers/security/policy/hcl/iam.rego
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

iam_policy_types := {
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
}

# A policy attribute is structured when it is an HCL map or a JSON string
# (heredoc, file()). A jsonencode(...) call arrives as unevaluated source text.
policy_document(policy) := policy if is_object(policy)

policy_document(policy) := doc if {
    is_string(policy)
    not startswith(policy, "${")
    doc := json.unmarshal(policy)
}

statement_actions(statement) := {a | some a in as_list(object.get(statement, "Action", []))}

statement_resources(statement) := {r | some r in as_list(object.get(statement, "Resource", []))}

# Statements from standalone and inline policies written as a map or JSON string.
iam_statements contains item if {
    some type in iam_policy_types
    some name, raw in object.get(input, ["resource", type], {})
    doc := policy_document(hcl_body(raw).policy)
    some statement in as_list(doc.Statement)
    item := {"source": sprintf("%s.%s", [type, name]), "statement": statement}
}

iam_statements contains item if {
    some name, raw in object.get(input, ["resource", "aws_iam_role"], {})
    some inline in as_list(object.get(hcl_body(raw), "inline_policy", []))
    doc := policy_document(inline.policy)
    some statement in as_list(doc.Statement)
    item := {"source": sprintf("aws_iam_role.%s (inline_policy)", [name]), "statement": statement}
}

# data "aws_iam_policy_document": effect defaults to Allow.
iam_statements contains item if {
    some name, raw in object.get(input, ["data", "aws_iam_policy_document"], {})
    some block in as_list(object.get(hcl_body(raw), "statement", []))
    statement := {
        "Effect": object.get(block, "effect", "Allow"),
        "Action": object.get(block, "actions", []),
        "Resource": object.get(block, "resources", []),
    }
    item := {"source": sprintf("data.aws_iam_policy_document.%s", [name]), "statement": statement}
}

deny contains msg if {
    some item in iam_statements
    item.statement.Effect == "Allow"
    "*" in statement_actions(item.statement)
    msg := sprintf("IAM policy '%s' must not use wildcard (*) actions", [item.source])
}

deny contains msg if {
    some item in iam_statements
    item.statement.Effect == "Allow"
    "*" in statement_resources(item.statement)
    some action in statement_actions(item.statement)
    action != "sts:AssumeRole"
    msg := sprintf("IAM policy '%s' must not use wildcard (*) resources", [item.source])
}

# Service-wide wildcards such as "s3:*" are broad but not always wrong.
warn contains msg if {
    some item in iam_statements
    item.statement.Effect == "Allow"
    some action in statement_actions(item.statement)
    endswith(action, ":*")
    msg := sprintf("IAM policy '%s' grants service-wide wildcard '%s'", [item.source, action])
}

# policy = jsonencode({...}) cannot be evaluated from source. Scan its text for
# the common mistakes; plan-time scanning is the authoritative check.
deny contains msg if {
    some type in iam_policy_types
    some name, raw in object.get(input, ["resource", type], {})
    text := hcl_body(raw).policy
    is_string(text)
    startswith(text, "${jsonencode(")
    regex.match(`(?i)"?Action"?\s*[=:]\s*(\[\s*)?\\?"\*\\?"`, text)
    msg := sprintf("IAM policy '%s.%s' must not use wildcard (*) actions (found in jsonencode)", [type, name])
}

deny contains msg if {
    some type in iam_policy_types
    some name, raw in object.get(input, ["resource", type], {})
    text := hcl_body(raw).policy
    is_string(text)
    startswith(text, "${jsonencode(")
    regex.match(`(?i)"?Resource"?\s*[=:]\s*(\[\s*)?\\?"\*\\?"`, text)
    not contains(text, "sts:AssumeRole")
    msg := sprintf("IAM policy '%s.%s' must not use wildcard (*) resources (found in jsonencode)", [type, name])
}
