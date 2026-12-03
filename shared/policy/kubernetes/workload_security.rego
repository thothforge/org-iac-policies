# shared/policy/kubernetes/workload_security.rego
#
# Pod Security Standards (baseline and restricted) and workload hygiene.
# Input is one Kubernetes object, as conftest evaluates each YAML document.
package main

import rego.v1

# Pod specs live in different places depending on the kind.
workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}

k8s_pod_spec := input.spec if input.kind == "Pod"

k8s_pod_spec := input.spec.template.spec if input.kind in workload_kinds

k8s_pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

k8s_label := sprintf("%s/%s", [input.kind, object.get(object.get(input, "metadata", {}), "name", "<unnamed>")])

k8s_containers contains container if some container in k8s_pod_spec.containers

k8s_containers contains container if some container in object.get(k8s_pod_spec, "initContainers", [])

k8s_security_context(container) := object.get(container, "securityContext", {})

k8s_pod_security_context := object.get(k8s_pod_spec, "securityContext", {})

# METADATA
# title: K8S-001 Privileged containers
# custom:
#   id: K8S-001
#   standard: Pod Security Standards baseline
deny contains msg if {
    some container in k8s_containers
    k8s_security_context(container).privileged == true
    msg := sprintf("K8S-001: %s container '%s' must not run privileged", [k8s_label, container.name])
}

# K8S-002: host namespaces
deny contains msg if {
    some field in ["hostNetwork", "hostPID", "hostIPC"]
    k8s_pod_spec[field] == true
    msg := sprintf("K8S-002: %s must not set %s", [k8s_label, field])
}

# K8S-003: hostPath volumes
deny contains msg if {
    some volume in object.get(k8s_pod_spec, "volumes", [])
    volume.hostPath
    msg := sprintf("K8S-003: %s must not use hostPath volume '%s'", [k8s_label, volume.name])
}

# K8S-004: run as non-root
run_as_non_root(container) if k8s_security_context(container).runAsNonRoot == true

run_as_non_root(container) if {
    not "runAsNonRoot" in object.keys(k8s_security_context(container))
    k8s_pod_security_context.runAsNonRoot == true
}

run_as_non_root(container) if k8s_security_context(container).runAsUser > 0

run_as_non_root(container) if {
    not "runAsUser" in object.keys(k8s_security_context(container))
    k8s_pod_security_context.runAsUser > 0
}

deny contains msg if {
    some container in k8s_containers
    not run_as_non_root(container)
    msg := sprintf("K8S-004: %s container '%s' must run as non-root (runAsNonRoot: true or a non-zero runAsUser)", [k8s_label, container.name])
}

# K8S-005: privilege escalation must be disabled explicitly
deny contains msg if {
    some container in k8s_containers
    object.get(k8s_security_context(container), "allowPrivilegeEscalation", true) != false
    msg := sprintf("K8S-005: %s container '%s' must set allowPrivilegeEscalation: false", [k8s_label, container.name])
}

# K8S-006: drop ALL capabilities and add only allowed ones
allowed_capabilities := {c | some c in data.config.kubernetes.allowed_added_capabilities} if {
    data.config.kubernetes.allowed_added_capabilities
}

allowed_capabilities := {"NET_BIND_SERVICE"} if {
    not data.config.kubernetes.allowed_added_capabilities
}

dropped_capabilities(container) := {upper(c) |
    some c in object.get(object.get(k8s_security_context(container), "capabilities", {}), "drop", [])
}

added_capabilities(container) := {upper(c) |
    some c in object.get(object.get(k8s_security_context(container), "capabilities", {}), "add", [])
}

deny contains msg if {
    some container in k8s_containers
    not "ALL" in dropped_capabilities(container)
    msg := sprintf("K8S-006: %s container '%s' must drop ALL capabilities", [k8s_label, container.name])
}

deny contains msg if {
    some container in k8s_containers
    extra := added_capabilities(container) - allowed_capabilities
    count(extra) > 0
    msg := sprintf("K8S-006: %s container '%s' adds capabilities that are not allowed: %v", [k8s_label, container.name, extra])
}

# K8S-007: seccomp profile
seccomp_ok(container) if {
    object.get(object.get(k8s_security_context(container), "seccompProfile", {}), "type", "") in {"RuntimeDefault", "Localhost"}
}

seccomp_ok(container) if {
    not "seccompProfile" in object.keys(k8s_security_context(container))
    object.get(object.get(k8s_pod_security_context, "seccompProfile", {}), "type", "") in {"RuntimeDefault", "Localhost"}
}

deny contains msg if {
    some container in k8s_containers
    not seccomp_ok(container)
    msg := sprintf("K8S-007: %s container '%s' must set seccompProfile to RuntimeDefault or Localhost", [k8s_label, container.name])
}

# K8S-008: requests and limits
resource_is_set(container, section, resource) if {
    object.get(object.get(object.get(container, "resources", {}), section, {}), resource, "") != ""
}

deny contains msg if {
    some container in k8s_containers
    some section in ["requests", "limits"]
    some resource in ["cpu", "memory"]
    not resource_is_set(container, section, resource)
    msg := sprintf("K8S-008: %s container '%s' must set resources.%s.%s", [k8s_label, container.name, section, resource])
}

# K8S-010: read-only root filesystem (warning)
warn contains msg if {
    some container in k8s_containers
    object.get(k8s_security_context(container), "readOnlyRootFilesystem", false) != true
    msg := sprintf("K8S-010: %s container '%s' should set readOnlyRootFilesystem: true", [k8s_label, container.name])
}

# K8S-011: probes on long-running workloads (warning)
probe_kinds := {"Deployment", "StatefulSet", "DaemonSet"}

warn contains msg if {
    input.kind in probe_kinds
    some container in k8s_pod_spec.containers
    some probe in ["livenessProbe", "readinessProbe"]
    not container[probe]
    msg := sprintf("K8S-011: %s container '%s' should define %s", [k8s_label, container.name, probe])
}

# K8S-014: do not use the default namespace (warning)
warn contains msg if {
    k8s_pod_spec
    object.get(object.get(input, "metadata", {}), "namespace", "") == "default"
    msg := sprintf("K8S-014: %s should not be deployed to the default namespace", [k8s_label])
}
