package preflight

import (
	"path/filepath"
	"strings"
	"testing"
)

const vaultValidHCL = `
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
`

func vaultFindings(t *testing.T, dir, content, ruleID string) []Finding {
	t.Helper()
	findings, err := CheckVault(FileSource{File: "vault.hcl", Dir: dir, Raw: []byte(content)})
	if err != nil {
		t.Fatalf("CheckVault: %v", err)
	}
	var out []Finding
	for _, f := range findings {
		if ruleID == "" || f.RuleID == ruleID || strings.HasPrefix(f.RuleID, "openbao/") && strings.HasPrefix(ruleID, "openbao/") {
			out = append(out, f)
		}
	}
	return out
}

func TestVaultValidConfig(t *testing.T) {
	t.Parallel()
	if got := vaultFindings(t, ".", vaultValidHCL, ""); len(got) != 0 {
		t.Fatalf("valid Vault config findings=%+v", got)
	}
	findings, err := CheckOpenBao(FileSource{File: "openbao.hcl", Raw: []byte(vaultValidHCL)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("valid OpenBao config findings=%+v", findings)
	}
}

func TestVaultStorageListenerSeal(t *testing.T) {
	t.Parallel()
	noStorage := strings.Replace(vaultValidHCL, "storage \"file\" {\n  path = \"/vault/data\"\n}\n", "", 1)
	if got := vaultFindings(t, ".", noStorage, "vault/storage"); len(got) != 1 {
		t.Fatalf("missing storage findings=%+v, want one", got)
	}
	twoStorage := vaultValidHCL + `
storage "raft" {
  path = "/vault/raft"
  node_id = "n1"
}
`
	if got := vaultFindings(t, ".", twoStorage, "vault/storage"); len(got) != 1 {
		t.Fatalf("two storage findings=%+v, want one", got)
	}
	noPath := strings.Replace(vaultValidHCL, "  path = \"/vault/data\"\n", "", 1)
	if got := vaultFindings(t, ".", noPath, "vault/storage"); len(got) != 1 {
		t.Fatalf("storage no path findings=%+v, want one", got)
	}
	badSeal := vaultValidHCL + `
seal "transit" {}
seal "transit" {}
seal "" {}
`
	if got := vaultFindings(t, ".", badSeal, "vault/seal"); len(got) != 2 {
		t.Fatalf("seal findings=%+v, want two", got)
	}
	noListener := strings.Replace(vaultValidHCL, "listener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = true\n}\n", "", 1)
	if got := vaultFindings(t, ".", noListener, "vault/listener"); len(got) != 1 {
		t.Fatalf("missing listener findings=%+v, want one", got)
	}
	badListener := strings.Replace(vaultValidHCL, "listener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = true\n}", "listener \"udp\" {\n  address = \"\"\n}", 1)
	if got := vaultFindings(t, ".", badListener, "vault/listener"); len(got) != 1 {
		t.Fatalf("bad listener findings=%+v, want one", got)
	}
}

func TestVaultURLsLeaseUI(t *testing.T) {
	t.Parallel()
	badURLs := strings.Replace(strings.Replace(vaultValidHCL, "https://vault.example.com:8200", "vault.example.com:8200", 1), "https://vault.example.com:8201", "ftp://vault.example.com:8201", 1)
	if got := vaultFindings(t, ".", badURLs, "vault/urls"); len(got) != 2 {
		t.Fatalf("bad url findings=%+v, want two", got)
	}
	badLease := strings.Replace(vaultValidHCL, "default_lease_ttl = \"768h\"\nmax_lease_ttl = \"768h\"", "default_lease_ttl = \"100h\"\nmax_lease_ttl = \"10h\"", 1)
	if got := vaultFindings(t, ".", badLease, "vault/lease"); len(got) != 1 {
		t.Fatalf("bad lease findings=%+v, want one", got)
	}
	badDuration := strings.Replace(vaultValidHCL, "default_lease_ttl = \"768h\"", "default_lease_ttl = \"often\"", 1)
	if got := vaultFindings(t, ".", badDuration, "vault/lease"); len(got) != 1 {
		t.Fatalf("bad duration findings=%+v, want one", got)
	}
	mlock := vaultValidHCL + "\ndisable_mlock = true\n"
	if got := vaultFindings(t, ".", mlock, "vault/ui"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("mlock findings=%+v, want one warning", got)
	}
}

func TestVaultListenerTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert, key := writeSelfSignedPair(t, dir, "vault")
	base := strings.Replace(vaultValidHCL, "  tls_disable = true\n", "", 1)
	tlsPair := base + "\n" // placeholder to keep format
	_ = tlsPair
	listener := `
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "` + filepath.Base(cert) + `"
  tls_key_file = "` + filepath.Base(key) + `"
  tls_min_version = "tls13"
}
`
	config := strings.Replace(vaultValidHCL, "listener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = true\n}\n", listener, 1)
	if got := vaultFindings(t, dir, config, "vault/listener"); len(got) != 0 {
		t.Fatalf("valid listener tls findings=%+v", got)
	}
	half := strings.Replace(config, "  tls_key_file = \""+filepath.Base(key)+"\"\n", "", 1)
	if got := vaultFindings(t, dir, half, "vault/listener"); len(got) != 1 {
		t.Fatalf("half tls findings=%+v, want one", got)
	}
	badMin := strings.Replace(config, "tls_min_version = \"tls13\"", "tls_min_version = \"sslv3\"", 1)
	if got := vaultFindings(t, dir, badMin, "vault/listener"); len(got) != 1 {
		t.Fatalf("bad min tls findings=%+v, want one", got)
	}
	weakMin := strings.Replace(config, "tls_min_version = \"tls13\"", "tls_min_version = \"tls10\"", 1)
	if got := vaultFindings(t, dir, weakMin, "vault/listener"); len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("weak min tls findings=%+v, want one warning", got)
	}
	badPair := strings.Replace(config, filepath.Base(key), filepath.Base(cert), 1)
	if got := vaultFindings(t, dir, badPair, "vault/listener"); len(got) < 1 {
		t.Fatalf("mismatched pair findings=%+v, want at least one", got)
	}
}

func TestVaultParseError(t *testing.T) {
	t.Parallel()
	if _, err := CheckVault(FileSource{File: "bad.hcl", Raw: []byte("listener \"tcp\" {")}); err == nil {
		t.Fatal("expected parse error")
	}
}
