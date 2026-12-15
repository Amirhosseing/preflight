api_addr = "vault.example.com:8200"
default_lease_ttl = "100h"
max_lease_ttl = "10h"
disable_mlock = true
listener "udp" {
  address = "0.0.0.0:8200"
}
storage "file" {
  path = "/vault/data"
}
storage "raft" {
  path = "/vault/raft"
}
seal "transit" {}
seal "transit" {}
