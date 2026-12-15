package preflight

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

type vaultRuleDef struct {
	id, title, description, reference string
	severity                          Severity
}

var vaultRuleDefs = []vaultRuleDef{
	{"listener", "Listener blocks have addresses and valid TLS settings", "At least one listener block is required; listener type must be tcp or unix, address is required, TLS cert/key files must be set together and load, and tls_min_version must be tls10, tls11, tls12 or tls13.", "internalshared/configutil/listener.go; helper/serverconfig/listener.go", SeverityError},
	{"storage", "Exactly one storage block is configured", "Only one storage or backend block is permitted; the type label is required; file and raft storage require path.", "helper/serverconfig/config.go ParseStorage", SeverityError},
	{"seal", "Seal blocks have unique non-empty names", "Every seal block needs a label and seal names must be unique.", "helper/serverconfig/config.go checkSealConfig", SeverityError},
	{"urls", "API and cluster addresses are valid URLs", "api_addr and cluster_addr, when set, must be absolute http(s) URLs with a host.", "helper/serverconfig/config.go; Vault server configuration", SeverityError},
	{"lease", "Lease TTL values are valid", "default_lease_ttl and max_lease_ttl must be valid durations, and max_lease_ttl cannot be shorter than default_lease_ttl.", "helper/serverconfig/config.go; Vault lease validation", SeverityError},
	{"ui", "UI, mlock and clustering booleans are valid", "Boolean settings must be booleans; disable_mlock=true is reported as a security warning.", "helper/serverconfig/config.go; internalshared/configutil/listener.go", SeverityError},
}

func vaultCatalog(prefix string) []Rule {
	rules := make([]Rule, 0, len(vaultRuleDefs))
	for _, d := range vaultRuleDefs {
		rules = append(rules, Rule{
			ID:              prefix + "/" + d.id,
			Title:           d.title,
			Description:     d.description,
			DefaultSeverity: d.severity,
			Reference:       d.reference,
		})
	}
	return rules
}

var vaultRules = vaultCatalog("vault")
var openbaoRules = vaultCatalog("openbao")

// VaultRules returns the HashiCorp Vault rule catalog.
func VaultRules() []Rule { return append([]Rule(nil), vaultRules...) }

// OpenBaoRules returns the OpenBao rule catalog.
func OpenBaoRules() []Rule { return append([]Rule(nil), openbaoRules...) }

// CheckVault validates a Vault HCL server configuration.
func CheckVault(src FileSource) ([]Finding, error) {
	return checkVaultLike(src, vaultRules, "vault")
}

// CheckOpenBao validates an OpenBao HCL server configuration.
func CheckOpenBao(src FileSource) ([]Finding, error) {
	return checkVaultLike(src, openbaoRules, "openbao")
}

func vaultFinding(rules []Rule, src FileSource, prefix, name string, severity Severity, message, suggestion string) Finding {
	return fileFinding(rules, src, prefix+"/"+name, severity, message, suggestion)
}

func checkVaultLike(src FileSource, rules []Rule, prefix string) ([]Finding, error) {
	file, diags := hclsyntax.ParseConfig(src.Raw, src.File, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse %s: %s", src.File, diags.Error())
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("parse %s: unsupported HCL body", src.File)
	}
	var findings []Finding
	add := func(name string, sev Severity, msg, fix string) {
		findings = append(findings, vaultFinding(rules, src, prefix, name, sev, msg, fix))
	}

	// Storage blocks.
	var storageBlocks []*hclsyntax.Block
	for _, b := range body.Blocks {
		if b.Type == "storage" || b.Type == "backend" {
			storageBlocks = append(storageBlocks, b)
		}
	}
	if len(storageBlocks) == 0 {
		add("storage", SeverityError,
			"no storage block is configured; Vault/OpenBao needs exactly one storage backend",
			"add a storage block such as storage \"file\" { path = \"/vault/data\" }")
	} else if len(storageBlocks) > 1 {
		add("storage", SeverityError,
			fmt.Sprintf("only one storage block is permitted, found %d", len(storageBlocks)),
			"keep exactly one storage block")
	} else {
		b := storageBlocks[0]
		if len(b.Labels) == 0 || strings.TrimSpace(b.Labels[0]) == "" {
			add("storage", SeverityError, "storage block has no backend type label",
				"add a backend type label such as storage \"file\" or storage \"raft\"")
		} else if b.Labels[0] == "file" || b.Labels[0] == "raft" {
			if _, present, _ := hclStringAttr(b.Body, "path"); !present {
				add("storage", SeverityError,
					fmt.Sprintf("storage %q requires a path attribute", b.Labels[0]),
					"set path inside the storage block")
			}
		}
	}

	// Listeners.
	listeners := 0
	for _, b := range body.Blocks {
		if b.Type != "listener" {
			continue
		}
		listeners++
		listenerType := "tcp"
		if len(b.Labels) > 0 {
			listenerType = b.Labels[0]
		}
		if listenerType != "tcp" && listenerType != "unix" {
			add("listener", SeverityError,
				fmt.Sprintf("unsupported listener type %q", listenerType),
				"use listener \"tcp\" or listener \"unix\"")
			continue
		}
		if addr, present, known := hclStringAttr(b.Body, "address"); !present || (known && strings.TrimSpace(addr) == "") {
			add("listener", SeverityError,
				"listener block is missing address",
				"set address inside the listener block, such as address = \"0.0.0.0:8200\"")
		}
		tlsDisable := false
		if raw, present, known := hclBoolAttr(b.Body, "tls_disable"); present && known {
			tlsDisable = raw
		} else if present && !known {
			tlsDisable = true // unknown expression; avoid cascading cert errors
		}
		cert, hasCert, certKnown := hclStringAttr(b.Body, "tls_cert_file")
		key, hasKey, keyKnown := hclStringAttr(b.Body, "tls_key_file")
		if !tlsDisable {
			if hasCert != hasKey {
				add("listener", SeverityError,
					"listener tls_cert_file and tls_key_file must be set together",
					"set both TLS files, or set tls_disable = true only for local testing")
			} else if hasCert && hasKey && certKnown && keyKnown {
				certPath := resolveRelative(src.Dir, cert)
				keyPath := resolveRelative(src.Dir, key)
				pairFilesOK := true
				if _, err := os.Stat(certPath); err != nil {
					pairFilesOK = false
					add("listener", SeverityError,
						"listener tls_cert_file does not exist: "+certPath,
						"make tls_cert_file point at a readable certificate file")
				}
				if _, err := os.Stat(keyPath); err != nil {
					pairFilesOK = false
					add("listener", SeverityError,
						"listener tls_key_file does not exist: "+keyPath,
						"make tls_key_file point at a readable key file")
				}
				if pairFilesOK {
					if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
						add("listener", SeverityError,
							"listener TLS certificate and key do not form a loadable pair: "+err.Error(),
							"replace them with a matching certificate/key pair")
					}
				}
			}
		}
		if minVersion, present, known := hclStringAttr(b.Body, "tls_min_version"); present && known && minVersion != "" {
			switch strings.ToLower(minVersion) {
			case "tls10", "tls11":
				add("listener", SeverityWarning,
					fmt.Sprintf("listener tls_min_version %q allows TLS versions below 1.2", minVersion),
					"use tls12 or tls13")
			case "tls12", "tls13":
			default:
				add("listener", SeverityError,
					fmt.Sprintf("listener tls_min_version %q is not supported", minVersion),
					"use tls12 or tls13")
			}
		} else if present && !known {
			// Expression cannot be evaluated offline.
		}
	}
	if listeners == 0 {
		add("listener", SeverityError,
			"no listener block is configured",
			"add a listener \"tcp\" block with address and TLS settings")
	}

	// Seals.
	sealNames := map[string]bool{}
	for _, b := range body.Blocks {
		if b.Type != "seal" {
			continue
		}
		name := ""
		if len(b.Labels) > 0 {
			name = strings.TrimSpace(b.Labels[0])
		}
		if name == "" {
			add("seal", SeverityError, "seal block has an empty name", "add a seal type label")
			continue
		}
		if sealNames[name] {
			add("seal", SeverityError, fmt.Sprintf("seal names must be unique: %s is repeated", name),
				"remove the duplicate seal block")
		}
		sealNames[name] = true
	}

	// URLs.
	for _, attrName := range []string{"api_addr", "cluster_addr"} {
		if raw, present, known := hclStringAttr(body, attrName); present && known && raw != "" {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("urls", SeverityError,
					fmt.Sprintf("%s %q must be an absolute http(s) URL", attrName, raw),
					"set "+attrName+" to a URL such as https://vault.example.com:8200")
			}
		}
	}

	// Lease TTLs.
	maxTTL, maxPresent, maxKnown := hclVaultDurationAttr(body, "max_lease_ttl")
	defaultTTL, defPresent, defKnown := hclVaultDurationAttr(body, "default_lease_ttl")
	if maxPresent && !maxKnown {
		add("lease", SeverityError, "max_lease_ttl is not a valid duration", "use a duration such as 768h or 30m")
	}
	if defPresent && !defKnown {
		add("lease", SeverityError, "default_lease_ttl is not a valid duration", "use a duration such as 768h or 30m")
	}
	if maxPresent && defPresent && maxKnown && defKnown && maxTTL < defaultTTL {
		add("lease", SeverityError,
			fmt.Sprintf("max_lease_ttl (%s) is shorter than default_lease_ttl (%s)", maxTTL, defaultTTL),
			"raise max_lease_ttl or lower default_lease_ttl")
	}

	// Boolean settings and mlock warning.
	for _, attrName := range []string{"ui", "disable_mlock", "disable_clustering", "raw_storage_endpoint", "disable_sealwrap"} {
		if raw, present, known := hclBoolAttr(body, attrName); present && known {
			if attrName == "disable_mlock" && raw {
				add("ui", SeverityWarning,
					"disable_mlock is true; Vault/OpenBao cannot prevent secrets from being swapped to disk",
					"leave disable_mlock unset or false when the platform supports mlock")
			}
		} else if present && !known {
			// Skip expressions that are not literals.
		}
	}
	return findings, nil
}

func resolveRelative(dir, path string) string {
	if path == "" || strings.HasPrefix(path, "/") || (len(path) > 1 && path[1] == ':') {
		return path
	}
	if dir == "" || dir == "." {
		return path
	}
	return dir + string(os.PathSeparator) + path
}

func hclAttrValue(attr *hclsyntax.Attribute) (cty.Value, bool) {
	val, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() {
		return cty.NilVal, false
	}
	return val, true
}

func hclStringAttr(body *hclsyntax.Body, name string) (value string, present, known bool) {
	attr, ok := body.Attributes[name]
	if !ok {
		return "", false, false
	}
	v, ok := hclAttrValue(attr)
	if !ok {
		return "", true, false
	}
	if v.Type() != cty.String {
		return "", true, false
	}
	return v.AsString(), true, true
}

func hclBoolAttr(body *hclsyntax.Body, name string) (value bool, present, known bool) {
	attr, ok := body.Attributes[name]
	if !ok {
		return false, false, false
	}
	v, ok := hclAttrValue(attr)
	if !ok {
		return false, true, false
	}
	if v.Type() == cty.Bool {
		return v.True(), true, true
	}
	if v.Type() == cty.String {
		b, err := strconv.ParseBool(v.AsString())
		if err == nil {
			return b, true, true
		}
	}
	return false, true, false
}

func hclVaultDurationAttr(body *hclsyntax.Body, name string) (d time.Duration, present, known bool) {
	attr, ok := body.Attributes[name]
	if !ok {
		return 0, false, false
	}
	v, ok := hclAttrValue(attr)
	if !ok {
		return 0, true, false
	}
	switch {
	case v.Type() == cty.String:
		raw := strings.TrimSpace(v.AsString())
		if raw == "" {
			return 0, true, false
		}
		if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return time.Duration(secs) * time.Second, true, true
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			return 0, true, false
		}
		return d, true, true
	case v.Type() == cty.Number:
		f, _ := v.AsBigFloat().Float64()
		return time.Duration(f * float64(time.Second)), true, true
	default:
		return 0, true, false
	}
}
