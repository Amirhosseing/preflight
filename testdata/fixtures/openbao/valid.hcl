api_addr = "https://vault.example.com:8200"
cluster_addr = "https://vault.example.com:8201"
default_lease_ttl = "768h"
max_lease_ttl = "768h"
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = true
}
storage "file" {
  path = "/vault/data"
}
