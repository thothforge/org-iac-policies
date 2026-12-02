# workloads/databases/policy/hcl/rds.rego
package main

import rego.v1

# ── Parameters from config.yaml ─────────────────────────────────────────────
default_min_backup_days := 7
default_production_patterns := ["prd", "prod", "production"]

min_backup_days := data.config.rds.min_backup_retention_days if {
    data.config.rds.min_backup_retention_days
}

min_backup_days := default_min_backup_days if {
    not data.config.rds.min_backup_retention_days
}

production_patterns := data.config.production_patterns if {
    data.config.production_patterns
}

production_patterns := default_production_patterns if {
    not data.config.production_patterns
}

is_production(name) if {
    some pattern in production_patterns
    contains(name, pattern)
}

# conftest wraps each HCL block body in a one-element list; older parsers emit the
# object directly. Accept both.
hcl_body(block) := block if is_object(block)

hcl_body(block) := block[0] if {
    is_array(block)
    count(block) > 0
}

as_list(value) := value if is_array(value)

as_list(value) := [value] if not is_array(value)

# ── Rules ────────────────────────────────────────────────────────────────────

# RDS must have multi-AZ in production
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    resource := hcl_body(raw)
    is_production(name)
    not resource.multi_az
    msg := sprintf("RDS instance '%s' must have Multi-AZ enabled in production", [name])
}

# RDS must have backup retention >= configured minimum
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    resource := hcl_body(raw)
    resource.backup_retention_period < min_backup_days
    msg := sprintf("RDS instance '%s' must have backup retention >= %d days (current: %d)", [name, min_backup_days, resource.backup_retention_period])
}

# RDS must not be publicly accessible
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    resource := hcl_body(raw)
    resource.publicly_accessible == true
    msg := sprintf("RDS instance '%s' must not be publicly accessible", [name])
}

# RDS instance class must be in allowed list (if configured)
warn contains msg if {
    data.config.rds.allowed_instance_classes
    some name, raw in object.get(input, ["resource", "aws_db_instance"], {})
    resource := hcl_body(raw)
    allowed := {c | some c in data.config.rds.allowed_instance_classes}
    not resource.instance_class in allowed
    msg := sprintf("RDS instance '%s' uses non-standard instance class '%s'", [name, resource.instance_class])
}
