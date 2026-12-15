package preflight

import "testing"

// FuzzFileAdapters feeds arbitrary YAML and HCL through the file-based
// adapters. The checks must never panic on malformed or adversarial input.
func FuzzFileAdapters(f *testing.F) {
	seeds := []string{
		"access_control:\n  default_policy: deny\n",
		"api_addr = \"https://vault.example.com:8200\"\nlistener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = true\n}\n",
		"log:\n  level: info\n",
		"---\n- a\n- b\n",
		"\x00\xff\xfe",
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}

	runners := []func(FileSource) ([]Finding, error){
		CheckAuthelia,
		CheckCrowdsec,
		CheckFalco,
		CheckTetragon,
		CheckTrivy,
		CheckVault,
		CheckOpenBao,
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, run := range runners {
			src := FileSource{File: "config", Dir: ".", Raw: data}
			_, _ = run(src)
		}
	})
}
