# layers/networking/policy/hcl/vpc.rego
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

open_cidrs := {"0.0.0.0/0", "::/0"}

# Each VPC needs a flow log that references it. A flow log for another VPC does not count.
vpc_has_flow_log(vpc_name) if {
    some _, raw in object.get(input, ["resource", "aws_flow_log"], {})
    vpc_id := hcl_body(raw).vpc_id
    is_string(vpc_id)
    pattern := sprintf(`^\$\{aws_vpc\.%s(\[[^\]]*\])?\.id\}$`, [vpc_name])
    regex.match(pattern, vpc_id)
}

deny contains msg if {
    some vpc_name, _ in object.get(input, ["resource", "aws_vpc"], {})
    not vpc_has_flow_log(vpc_name)
    msg := sprintf("VPC '%s' must have flow logs enabled", [vpc_name])
}

# Ingress rules from every place Terraform can declare them.
ingress_rules contains rule if {
    some name, raw in object.get(input, ["resource", "aws_security_group_rule"], {})
    body := hcl_body(raw)
    body.type == "ingress"
    rule := {
        "id": sprintf("aws_security_group_rule.%s", [name]),
        "cidrs": {c | some c in array.concat(as_list(object.get(body, "cidr_blocks", [])), as_list(object.get(body, "ipv6_cidr_blocks", [])))},
        "from": object.get(body, "from_port", null),
        "to": object.get(body, "to_port", null),
        "protocol": object.get(body, "protocol", null),
    }
}

ingress_rules contains rule if {
    some name, raw in object.get(input, ["resource", "aws_security_group"], {})
    some block in as_list(object.get(hcl_body(raw), "ingress", []))
    rule := {
        "id": sprintf("aws_security_group.%s", [name]),
        "cidrs": {c | some c in array.concat(as_list(object.get(block, "cidr_blocks", [])), as_list(object.get(block, "ipv6_cidr_blocks", [])))},
        "from": object.get(block, "from_port", null),
        "to": object.get(block, "to_port", null),
        "protocol": object.get(block, "protocol", null),
    }
}

ingress_rules contains rule if {
    some name, raw in object.get(input, ["resource", "aws_vpc_security_group_ingress_rule"], {})
    body := hcl_body(raw)
    rule := {
        "id": sprintf("aws_vpc_security_group_ingress_rule.%s", [name]),
        "cidrs": {c | some c in [object.get(body, "cidr_ipv4", ""), object.get(body, "cidr_ipv6", "")]},
        "from": object.get(body, "from_port", null),
        "to": object.get(body, "to_port", null),
        "protocol": object.get(body, "ip_protocol", null),
    }
}

all_ports(rule) if rule.protocol in {"-1", -1}

all_ports(rule) if {
    rule.from == 0
    rule.to == 65535
}

deny contains msg if {
    some rule in ingress_rules
    count(rule.cidrs & open_cidrs) > 0
    all_ports(rule)
    msg := sprintf("Security group rule '%s' allows unrestricted ingress (0.0.0.0/0 all ports)", [rule.id])
}

# No public subnets in production
deny contains msg if {
    some name, raw in object.get(input, ["resource", "aws_subnet"], {})
    hcl_body(raw).map_public_ip_on_launch == true
    contains(name, "prd")
    msg := sprintf("Subnet '%s' must not map public IPs in production", [name])
}
