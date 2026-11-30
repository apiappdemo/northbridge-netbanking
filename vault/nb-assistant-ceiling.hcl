# Upper bound for northbridge_assistant_new: whatever a user grants it, it can never exceed this.
# Customer-scoped reads and the transfer/beneficiary writes the assistant needs; no admin, no limit changes.
path "netbanking/customers/+/accounts"      { capabilities = ["read"] }
path "netbanking/customers/+/limit"         { capabilities = ["read"] }
path "netbanking/customers/+/beneficiaries" { capabilities = ["read", "create", "update"] }
path "netbanking/customers/+/transfers"     { capabilities = ["create", "update"] }
path "netbanking/admin/*"                   { capabilities = ["deny"] }
