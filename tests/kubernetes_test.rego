# Unit tests for the Kubernetes policies. Run: opa test <policies> tests/
# Inputs match what conftest passes: one Kubernetes object per evaluation.
package main

import rego.v1

# ── builders ────────────────────────────────────────────────────────────────

k8s_test_hardened := {
    "name": "app",
    "image": "ghcr.io/example/app:1.2.3",
    "securityContext": {
        "allowPrivilegeEscalation": false,
        "readOnlyRootFilesystem": true,
        "runAsNonRoot": true,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    },
    "resources": {
        "requests": {"cpu": "100m", "memory": "64Mi"},
        "limits": {"cpu": "200m", "memory": "128Mi"},
    },
    "livenessProbe": {"httpGet": {"path": "/", "port": 80}},
    "readinessProbe": {"httpGet": {"path": "/", "port": 80}},
}

k8s_test_pod(container) := {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "p", "namespace": "shop"},
    "spec": {"containers": [container]},
}

k8s_test_deployment(pod_spec) := {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "d", "namespace": "shop"},
    "spec": {"template": {"spec": pod_spec}},
}

k8s_test_msgs(rule_set, prefix) := {m | some m in rule_set; startswith(m, prefix)}

# ── a hardened workload is clean ────────────────────────────────────────────

test_k8s_hardened_pod_has_no_findings if {
    d := deny with input as k8s_test_pod(k8s_test_hardened)
    w := warn with input as k8s_test_pod(k8s_test_hardened)
    count({m | some m in d; startswith(m, "K8S-")}) == 0
    count({m | some m in w; startswith(m, "K8S-")}) == 0
}

# ── pod spec location per kind ──────────────────────────────────────────────

test_k8s_deployment_pod_spec_is_checked if {
    msgs := deny with input as k8s_test_deployment({"containers": [object.union(k8s_test_hardened, {"securityContext": {"privileged": true}})]})
    count(k8s_test_msgs(msgs, "K8S-001")) == 1
}

test_k8s_cronjob_pod_spec_is_checked if {
    msgs := deny with input as {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "c"},
        "spec": {"jobTemplate": {"spec": {"template": {"spec": {"hostPID": true, "containers": [k8s_test_hardened]}}}}},
    }
    count(k8s_test_msgs(msgs, "K8S-002")) == 1
}

test_k8s_init_containers_are_checked if {
    msgs := deny with input as k8s_test_deployment({"containers": [k8s_test_hardened], "initContainers": [{"name": "init", "image": "busybox:1.36", "securityContext": {"privileged": true}}]})
    count(k8s_test_msgs(msgs, "K8S-001")) == 1
}

test_k8s_non_workload_kinds_are_ignored if {
    msgs := deny with input as {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}, "data": {"a": "b"}}
    count({m | some m in msgs; startswith(m, "K8S-")}) == 0
}

# ── K8S-001 .. K8S-003 baseline ─────────────────────────────────────────────

test_k8s_001_privileged if {
    msgs := deny with input as k8s_test_pod(object.union(k8s_test_hardened, {"securityContext": {"privileged": true}}))
    count(k8s_test_msgs(msgs, "K8S-001")) == 1
}

test_k8s_002_host_namespaces if {
    msgs := deny with input as k8s_test_deployment({"hostNetwork": true, "hostIPC": true, "containers": [k8s_test_hardened]})
    count(k8s_test_msgs(msgs, "K8S-002")) == 2
}

test_k8s_003_host_path if {
    msgs := deny with input as k8s_test_deployment({"volumes": [{"name": "h", "hostPath": {"path": "/"}}], "containers": [k8s_test_hardened]})
    count(k8s_test_msgs(msgs, "K8S-003")) == 1
}

test_k8s_003_emptydir_is_fine if {
    msgs := deny with input as k8s_test_deployment({"volumes": [{"name": "t", "emptyDir": {}}], "containers": [k8s_test_hardened]})
    count(k8s_test_msgs(msgs, "K8S-003")) == 0
}

# ── K8S-004 non-root ────────────────────────────────────────────────────────

test_k8s_004_root_user_is_denied if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"runAsUser": 0}})
    count(k8s_test_msgs(msgs, "K8S-004")) == 1
}

test_k8s_004_missing_setting_is_denied if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(msgs, "K8S-004")) == 1
}

test_k8s_004_pod_level_run_as_non_root_counts if {
    pod := {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"securityContext": {"runAsNonRoot": true}, "containers": [{"name": "a", "image": "x:1"}]}}
    msgs := deny with input as pod
    count(k8s_test_msgs(msgs, "K8S-004")) == 0
}

test_k8s_004_container_overrides_pod_level_non_root if {
    pod := {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"securityContext": {"runAsNonRoot": true}, "containers": [{"name": "a", "image": "x:1", "securityContext": {"runAsNonRoot": false}}]}}
    msgs := deny with input as pod
    count(k8s_test_msgs(msgs, "K8S-004")) == 1
}

test_k8s_004_non_zero_user_is_accepted if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"runAsUser": 1000}})
    count(k8s_test_msgs(msgs, "K8S-004")) == 0
}

# ── K8S-005 .. K8S-007 restricted ───────────────────────────────────────────

test_k8s_005_privilege_escalation_must_be_explicitly_false if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(msgs, "K8S-005")) == 1
}

test_k8s_005_true_is_denied if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"allowPrivilegeEscalation": true}})
    count(k8s_test_msgs(msgs, "K8S-005")) == 1
}

test_k8s_006_must_drop_all if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"capabilities": {"drop": ["NET_RAW"]}}})
    count(k8s_test_msgs(msgs, "K8S-006")) == 1
}

test_k8s_006_drop_is_case_insensitive if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"capabilities": {"drop": ["all"]}}})
    count(k8s_test_msgs(msgs, "K8S-006")) == 0
}

test_k8s_006_added_capability_is_denied if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN"]}}})
    count(k8s_test_msgs(msgs, "K8S-006")) == 1
}

test_k8s_006_allowed_capability_passes if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}}})
    count(k8s_test_msgs(msgs, "K8S-006")) == 0
}

test_k8s_006_allowed_list_comes_from_config if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"capabilities": {"drop": ["ALL"], "add": ["CHOWN"]}}})
        with data.config as {"kubernetes": {"allowed_added_capabilities": ["CHOWN"]}}
    count(k8s_test_msgs(msgs, "K8S-006")) == 0
}

test_k8s_007_seccomp_missing if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(msgs, "K8S-007")) == 1
}

test_k8s_007_unconfined_is_denied if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "securityContext": {"seccompProfile": {"type": "Unconfined"}}})
    count(k8s_test_msgs(msgs, "K8S-007")) == 1
}

test_k8s_007_pod_level_profile_counts if {
    pod := {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"securityContext": {"seccompProfile": {"type": "RuntimeDefault"}}, "containers": [{"name": "a", "image": "x:1"}]}}
    msgs := deny with input as pod
    count(k8s_test_msgs(msgs, "K8S-007")) == 0
}

# ── K8S-008 resources ───────────────────────────────────────────────────────

test_k8s_008_missing_resources_reports_all_four if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(msgs, "K8S-008")) == 4
}

test_k8s_008_missing_memory_limit_only if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "x:1", "resources": {"requests": {"cpu": "1", "memory": "1Gi"}, "limits": {"cpu": "1"}}})
    msgs_008 := k8s_test_msgs(msgs, "K8S-008")
    count(msgs_008) == 1
    some m in msgs_008
    contains(m, "limits.memory")
}

# ── K8S-009 images ──────────────────────────────────────────────────────────

test_k8s_009_latest_tag if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "nginx:latest"})
    count(k8s_test_msgs(msgs, "K8S-009")) == 1
}

test_k8s_009_no_tag if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "nginx"})
    count(k8s_test_msgs(msgs, "K8S-009")) == 1
}

test_k8s_009_registry_port_is_not_a_tag if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "registry.local:5000/team/app"})
    count(k8s_test_msgs(msgs, "K8S-009")) == 1
}

test_k8s_009_registry_port_with_tag_passes if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "registry.local:5000/team/app:2.0"})
    count(k8s_test_msgs(msgs, "K8S-009")) == 0
}

test_k8s_009_digest_passes if {
    msgs := deny with input as k8s_test_pod({"name": "a", "image": "nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
    count(k8s_test_msgs(msgs, "K8S-009")) == 0
}

test_k8s_009_digest_warning_is_opt_in if {
    pod := k8s_test_pod({"name": "a", "image": "nginx:1.27"})
    without_config := warn with input as pod
    with_config := warn with input as pod with data.config as {"kubernetes": {"warn_missing_digest": true}}
    count(k8s_test_msgs(without_config, "K8S-009")) == 0
    count(k8s_test_msgs(with_config, "K8S-009")) == 1
}

# ── warnings ────────────────────────────────────────────────────────────────

test_k8s_010_writable_root_fs_warns if {
    msgs := warn with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(msgs, "K8S-010")) == 1
}

test_k8s_011_probes_are_checked_for_deployments_only if {
    deployment := warn with input as k8s_test_deployment({"containers": [{"name": "a", "image": "x:1"}]})
    pod := warn with input as k8s_test_pod({"name": "a", "image": "x:1"})
    count(k8s_test_msgs(deployment, "K8S-011")) == 2
    count(k8s_test_msgs(pod, "K8S-011")) == 0
}

test_k8s_014_default_namespace_warns if {
    pod := {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "default"}, "spec": {"containers": [k8s_test_hardened]}}
    msgs := warn with input as pod
    count(k8s_test_msgs(msgs, "K8S-014")) == 1
}

# ── RBAC ────────────────────────────────────────────────────────────────────

test_k8s_012_wildcards_in_role if {
    role := {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "r"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}]}
    msgs := deny with input as role
    count(k8s_test_msgs(msgs, "K8S-012")) == 1
}

test_k8s_012_specific_rules_pass if {
    role := {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "r"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]}
    msgs := deny with input as role
    count(k8s_test_msgs(msgs, "K8S-012")) == 0
}

test_k8s_013_cluster_admin_for_user if {
    binding := {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"}, "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "dev@example.com"}]}
    msgs := deny with input as binding
    count(k8s_test_msgs(msgs, "K8S-013")) == 1
}

test_k8s_013_system_subjects_are_allowed if {
    binding := {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"}, "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "Group", "name": "system:masters"}]}
    msgs := deny with input as binding
    count(k8s_test_msgs(msgs, "K8S-013")) == 0
}
