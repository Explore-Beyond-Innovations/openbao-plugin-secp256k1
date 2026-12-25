storage "raft" {
  path    = "/openbao/file"
  node_id = "n1"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
plugin_directory = "/openbao/plugins"
api_addr         = "http://127.0.0.1:8200"
cluster_addr     = "http://127.0.0.1:8201"
disable_mlock    = true
audit "file" "tofile" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
