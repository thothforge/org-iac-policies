# domains/platform/policy/hcl/modules.rego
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

# Platform: modules from GitHub must pin an exact version (no branches or ranges)
deny contains msg if {
    some name, raw in object.get(input, ["module"], {})
    source := hcl_body(raw).source
    contains(source, "github.com")
    not regex.match(`\?ref=v?\d+\.\d+\.\d+`, source)
    msg := sprintf("Module '%s' must pin an exact version (use ?ref=vX.Y.Z)", [name])
}
