# workloads/containers/policy/hcl/ecs.rego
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

# container_definitions is JSON. It arrives as a string (heredoc, file()), a
# structured list, or the unevaluated source of jsonencode([...]).
structured_containers(definitions) := as_list(definitions) if not is_string(definitions)

structured_containers(definitions) := containers if {
    is_string(definitions)
    not startswith(definitions, "${")
    containers := as_list(json.unmarshal(definitions))
}

# ECS tasks must not run as root
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_ecs_task_definition"], {})
    some container in structured_containers(hcl_body(raw).container_definitions)
    container.user == "root"
    msg := sprintf("ECS task '%s' must not run containers as root", [name])
}

deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_ecs_task_definition"], {})
    text := hcl_body(raw).container_definitions
    startswith(text, "${jsonencode(")
    regex.match(`(?i)"?user"?\s*[=:]\s*\\?"root\\?"`, text)
    msg := sprintf("ECS task '%s' must not run containers as root (found in jsonencode)", [name])
}

# ECS tasks must have logging configured
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_ecs_task_definition"], {})
    some container in structured_containers(hcl_body(raw).container_definitions)
    not container.logConfiguration
    msg := sprintf("ECS task '%s' container must have logging configured", [name])
}

# jsonencode source is checked for the task as a whole, not per container.
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_ecs_task_definition"], {})
    text := hcl_body(raw).container_definitions
    startswith(text, "${jsonencode(")
    not contains(text, "logConfiguration")
    msg := sprintf("ECS task '%s' container must have logging configured (found in jsonencode)", [name])
}
