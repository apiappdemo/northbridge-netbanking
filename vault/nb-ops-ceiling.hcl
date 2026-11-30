# Upper bound for northbridge_ops_agent_new: read-only back-office view. It can never move money,
# change beneficiaries or change limits, even if a user's policy would allow it.
path "netbanking/customers/+/accounts" { capabilities = ["read"] }
path "netbanking/customers/+/limit"    { capabilities = ["read"] }
path "netbanking/customers/+/transfers"     { capabilities = ["deny"] }
path "netbanking/customers/+/beneficiaries" { capabilities = ["deny"] }
path "netbanking/admin/*"                   { capabilities = ["deny"] }
