# shared/policy/kubernetes/rbac.rego
package main

import rego.v1

rbac_label := sprintf("%s/%s", [input.kind, object.get(object.get(input, "metadata", {}), "name", "<unnamed>")])

# K8S-012: no wildcards in Role and ClusterRole rules
deny contains msg if {
    input.kind in {"Role", "ClusterRole"}
    some rule in object.get(input, "rules", [])
    some field in ["verbs", "resources", "apiGroups"]
    "*" in object.get(rule, field, [])
    msg := sprintf("K8S-012: %s must not use '*' in rules[].%s", [rbac_label, field])
}

# K8S-013: cluster-admin must not be bound to non-system subjects
deny contains msg if {
    input.kind in {"RoleBinding", "ClusterRoleBinding"}
    input.roleRef.name == "cluster-admin"
    some subject in object.get(input, "subjects", [])
    not startswith(object.get(subject, "name", ""), "system:")
    msg := sprintf("K8S-013: %s binds cluster-admin to %s '%s'", [rbac_label, object.get(subject, "kind", "subject"), object.get(subject, "name", "")])
}
