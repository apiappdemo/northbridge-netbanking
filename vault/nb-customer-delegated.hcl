path "netbanking/customers/{{identity.entity.name}}/accounts"      { capabilities = ["read"] }
path "netbanking/customers/{{identity.entity.name}}/limit"         { capabilities = ["read"] }
path "netbanking/customers/{{identity.entity.name}}/beneficiaries" { capabilities = ["read", "create", "update"] }
path "netbanking/customers/{{identity.entity.name}}/transfers"     { capabilities = ["create", "update"] }
path "netbanking/admin/*"                                          { capabilities = ["deny"] }
