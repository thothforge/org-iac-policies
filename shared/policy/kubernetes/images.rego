# shared/policy/kubernetes/images.rego
package main

import rego.v1

image_workload_kinds := {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"}

image_pod_spec := input.spec if input.kind == "Pod"

image_pod_spec := input.spec.template.spec if input.kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}

image_pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

image_label := sprintf("%s/%s", [input.kind, object.get(object.get(input, "metadata", {}), "name", "<unnamed>")])

image_containers contains container if some container in image_pod_spec.containers

image_containers contains container if some container in object.get(image_pod_spec, "initContainers", [])

# The tag is whatever follows the last colon of the last path segment.
image_name_part(image) := split(image, "/")[count(split(image, "/")) - 1]

has_digest(image) if contains(image, "@sha256:")

image_tag(image) := tag if {
    not has_digest(image)
    contains(image_name_part(image), ":")
    parts := split(image_name_part(image), ":")
    tag := parts[count(parts) - 1]
}

# K8S-009: pin images with an explicit tag that is not "latest", or with a digest
deny contains msg if {
    input.kind in image_workload_kinds
    some container in image_containers
    not has_digest(container.image)
    not image_tag(container.image)
    msg := sprintf("K8S-009: %s container '%s' image '%s' has no tag. Pin a version or a digest", [image_label, container.name, container.image])
}

deny contains msg if {
    input.kind in image_workload_kinds
    some container in image_containers
    image_tag(container.image) == "latest"
    msg := sprintf("K8S-009: %s container '%s' image '%s' uses the mutable tag 'latest'", [image_label, container.name, container.image])
}

warn contains msg if {
    data.config.kubernetes.warn_missing_digest == true
    input.kind in image_workload_kinds
    some container in image_containers
    not has_digest(container.image)
    msg := sprintf("K8S-009: %s container '%s' image '%s' is not pinned by digest", [image_label, container.name, container.image])
}
