package main

import rego.v1

cfn_naming_pattern := `^(Dev|Stg|Prd)[A-Z][a-zA-Z0-9]+$`

warn contains msg if {
    resource := input.Resources[name]
    not regex.match(cfn_naming_pattern, name)
    msg := sprintf("%s (%s) does not follow naming convention '{Env}{ServiceName}'", [name, resource.Type])
}
