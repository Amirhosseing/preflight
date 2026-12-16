package preflight

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

var dexRules = []Rule{
	{
		ID:              "dex/issuer",
		Title:           "Issuer is a valid absolute URL",
		Description:     "dex requires issuer in the config file and uses it as the canonical OIDC issuer URL; it must be an absolute http(s) URL with a host and no query or fragment. Plain http is warned about.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Config.Validate; server/oauth2 IssuerURL",
	},
	{
		ID:              "dex/storage",
		Title:           "Storage type and configuration are valid",
		Description:     "storage.type must be etcd, kubernetes, memory, sqlite3, postgres or mysql and storage.config must be present; sqlite3 needs a file, PostgreSQL/MySQL need host, port, database and user, and etcd needs at least one endpoint.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Config.Validate, storages map and Storage.UnmarshalJSON",
	},
	{
		ID:              "dex/web",
		Title:           "Web listener and TLS certificate pair are valid",
		Description:     "dex needs web.http or web.https to listen; when web.https is set web.tlsCert and web.tlsKey are required, must exist and form a loadable pair.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Config.Validate Web fields; server/config.go WebConfig",
	},
	{
		ID:              "dex/tls-options",
		Title:           "TLS versions, ciphers and curves are supported",
		Description:     "web and gRPC TLS version bounds must be 1.2 or 1.3 with min <= max; web.tlsCiphers and web.tlsCurvePreferences must use names supported by Go's crypto/tls.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Config.Validate, parseCipherSuites, parseCurvePreferences",
	},
	{
		ID:              "dex/grpc",
		Title:           "gRPC listener and TLS settings are consistent",
		Description:     "gRPC TLS cert and key must be set together, require grpc.addr, client CA needs a server cert, and grpc.addr must differ from the web listeners.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Config.Validate GRPC fields",
	},
	{
		ID:              "dex/oauth2",
		Title:           "OAuth2 grants, response types and PKCE are valid",
		Description:     "oauth2.grantTypes and responseTypes must be supported values, the password grant needs oauth2.passwordConnector, and PKCE challenge methods may only be S256 or plain.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go OAuth2; server/config.go supportedTypes and PKCE validation",
	},
	{
		ID:              "dex/clients",
		Title:           "Static clients have valid identifiers and redirect URIs",
		Description:     "Each staticClients entry needs a unique id or idEnv, a secret or secretEnv unless public, and redirect URIs that are relative paths or absolute http(s) URLs.",
		DefaultSeverity: SeverityError,
		Reference:       "storage/storage.go Client; cmd/dex/config.go staticClient validation",
	},
	{
		ID:              "dex/connectors",
		Title:           "Connectors have unique IDs and types",
		Description:     "Every connectors entry needs a non-empty type and a unique id; duplicate or missing connector IDs make the Dex configuration ambiguous or fail startup.",
		DefaultSeverity: SeverityError,
		Reference:       "cmd/dex/config.go Connector; server connector initialization",
	},
}

// DexRules returns the adapter's rule catalog.
func DexRules() []Rule { return append([]Rule(nil), dexRules...) }

func newDexFinding(src FileSource, id string, severity Severity, message, suggestion string) Finding {
	return fileFinding(dexRules, src, id, severity, message, suggestion)
}

// CheckDex validates a Dex YAML configuration file.
func CheckDex(src FileSource) ([]Finding, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	findings = append(findings, checkDexIssuer(src, root)...)
	findings = append(findings, checkDexStorage(src, root)...)
	findings = append(findings, checkDexWeb(src, root)...)
	findings = append(findings, checkDexTLSOptions(src, root)...)
	findings = append(findings, checkDexGRPC(src, root)...)
	findings = append(findings, checkDexOAuth2(src, root)...)
	findings = append(findings, checkDexClients(src, root)...)
	findings = append(findings, checkDexConnectors(src, root)...)
	return findings, nil
}

func dexNestedMap(root map[string]any, path ...string) map[string]any {
	v, ok := yamlGet(root, path...)
	if !ok {
		return nil
	}
	m, _ := yamlMap(v)
	return m
}

func dexString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := yamlString(m[key])
	return strings.TrimSpace(s)
}

func dexBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := yamlBool(m[key])
	return b
}

func dexList(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	return yamlStringList(m[key])
}

func dexValidAbsoluteHTTP(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func checkDexIssuer(src FileSource, root map[string]any) []Finding {
	raw, _ := yamlOptionalString(root, "issuer")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []Finding{newDexFinding(src, "dex/issuer", SeverityError,
			"issuer is missing or empty", "set issuer to the public Dex URL, for example https://dex.example.com")}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return []Finding{newDexFinding(src, "dex/issuer", SeverityError,
			fmt.Sprintf("issuer %q must be an absolute http(s) URL with a host and no query, fragment or user info", raw),
			"use a URL such as https://dex.example.com or http://127.0.0.1:5556/dex")}
	}
	if u.Scheme == "http" {
		return []Finding{newDexFinding(src, "dex/issuer", SeverityWarning,
			"issuer uses plain http; production clients should use https", "serve Dex behind HTTPS and use an https:// issuer URL")}
	}
	return nil
}

var dexStorageTypes = map[string]bool{
	"etcd": true, "kubernetes": true, "memory": true, "sqlite3": true, "postgres": true, "mysql": true,
}

func checkDexStorage(src FileSource, root map[string]any) []Finding {
	storage := dexNestedMap(root, "storage")
	if storage == nil {
		return []Finding{newDexFinding(src, "dex/storage", SeverityError,
			"storage is missing", "configure storage with a type and config; for example type: sqlite3 and config.file")}
	}
	var findings []Finding
	typ := strings.ToLower(dexString(storage, "type"))
	if typ == "" {
		findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
			"storage.type is missing", "use etcd, kubernetes, memory, sqlite3, postgres or mysql"))
	} else if !dexStorageTypes[typ] {
		findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
			fmt.Sprintf("storage.type %q is not supported", typ),
			"use etcd, kubernetes, memory, sqlite3, postgres or mysql"))
		return findings
	}
	config := dexNestedMap(storage, "config")
	if config == nil && typ != "memory" && typ != "kubernetes" {
		findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
			"storage.config is missing", "provide storage.config for the selected storage type"))
		return findings
	}
	switch typ {
	case "sqlite3":
		if dexString(config, "file") == "" {
			findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
				"sqlite3 storage requires storage.config.file", "set storage.config.file to the SQLite database path"))
		}
	case "postgres", "mysql":
		for _, key := range []string{"host", "database", "user"} {
			if dexString(config, key) == "" {
				findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
					fmt.Sprintf("%s storage requires storage.config.%s", typ, key),
					fmt.Sprintf("set storage.config.%s", key)))
			}
		}
		if port, ok := yamlOptionalInt(config, "port"); ok && (port < 1 || port > 65535) {
			findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
				fmt.Sprintf("storage.config.port %d is not a valid TCP port", port), "use a port between 1 and 65535"))
		}
	case "etcd":
		endpoints := dexList(config, "endpoints")
		if len(endpoints) == 0 {
			findings = append(findings, newDexFinding(src, "dex/storage", SeverityError,
				"etcd storage requires at least one storage.config.endpoints entry",
				"list one or more etcd endpoints, for example http://etcd:2379"))
		}
	}
	return findings
}

func checkDexWeb(src FileSource, root map[string]any) []Finding {
	web := dexNestedMap(root, "web")
	if web == nil {
		return []Finding{newDexFinding(src, "dex/web", SeverityError,
			"web is missing", "configure web.http or web.https with a listen address")}
	}
	var findings []Finding
	httpAddr := dexString(web, "http")
	httpsAddr := dexString(web, "https")
	if httpAddr == "" && httpsAddr == "" {
		findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
			"web.http and web.https are both empty; Dex has no address to listen on",
			"set web.http or web.https to a listen address"))
	}
	if httpsAddr != "" {
		cert := dexString(web, "tlsCert")
		key := dexString(web, "tlsKey")
		if cert == "" {
			findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
				"web.https is set but web.tlsCert is empty", "set web.tlsCert to the PEM certificate path"))
		}
		if key == "" {
			findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
				"web.https is set but web.tlsKey is empty", "set web.tlsKey to the PEM private key path"))
		}
		if cert != "" && key != "" {
			certPath := resolveDexPath(src, cert)
			keyPath := resolveDexPath(src, key)
			if _, err := os.Stat(certPath); err != nil {
				findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
					"web.tlsCert file does not exist: "+certPath, "point web.tlsCert at a readable PEM certificate"))
			} else if _, err := os.Stat(keyPath); err != nil {
				findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
					"web.tlsKey file does not exist: "+keyPath, "point web.tlsKey at a readable PEM private key"))
			} else if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
				findings = append(findings, newDexFinding(src, "dex/web", SeverityError,
					"web.tlsCert and web.tlsKey do not form a loadable pair: "+err.Error(),
					"replace the files with a matching PEM certificate chain and private key"))
			}
		}
	}
	return findings
}

func resolveDexPath(src FileSource, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(src.Dir, path)
}

func dexTLSVersionOK(v string) bool { return v == "" || v == "1.2" || v == "1.3" }

func checkTLSOptions(src FileSource, web, grpc map[string]any, webTLS, grpcTLS bool) []Finding {
	var findings []Finding
	checkBounds := func(m map[string]any, minKey, maxKey string) {
		if m == nil {
			return
		}
		minV := dexString(m, minKey)
		maxV := dexString(m, maxKey)
		if !dexTLSVersionOK(minV) {
			findings = append(findings, newDexFinding(src, "dex/tls-options", SeverityError,
				fmt.Sprintf("%s %q is not supported", minKey, minV), "use TLS 1.2 or 1.3"))
		}
		if !dexTLSVersionOK(maxV) {
			findings = append(findings, newDexFinding(src, "dex/tls-options", SeverityError,
				fmt.Sprintf("%s %q is not supported", maxKey, maxV), "use TLS 1.2 or 1.3"))
		}
		if minV != "" && maxV != "" && dexTLSVersionOK(minV) && dexTLSVersionOK(maxV) && minV > maxV {
			findings = append(findings, newDexFinding(src, "dex/tls-options", SeverityError,
				fmt.Sprintf("%s (%s) is greater than %s (%s)", minKey, minV, maxKey, maxV),
				"lower the minimum version or raise the maximum version"))
		}
	}
	if webTLS {
		checkBounds(web, "tlsMinVersion", "tlsMaxVersion")
		allowedCiphers := map[string]bool{}
		for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			allowedCiphers[c.Name] = true
		}
		for _, name := range dexList(web, "tlsCiphers") {
			if !allowedCiphers[name] {
				findings = append(findings, newDexFinding(src, "dex/tls-options", SeverityError,
					fmt.Sprintf("web.tlsCiphers contains unsupported cipher %q", name),
					"use a Go crypto/tls cipher suite name"))
			}
		}
		allowedCurves := map[string]bool{
			"X25519": true, "X25519MLKEM768": true, "SecP256r1MLKEM768": true,
			"SecP384r1MLKEM1024": true, "P-256": true, "P-384": true, "P-521": true,
		}
		for _, name := range dexList(web, "tlsCurvePreferences") {
			if !allowedCurves[name] {
				findings = append(findings, newDexFinding(src, "dex/tls-options", SeverityError,
					fmt.Sprintf("web.tlsCurvePreferences contains unsupported curve %q", name),
					"use a Go crypto/tls curve name"))
			}
		}
	}
	if grpcTLS {
		checkBounds(grpc, "tlsMinVersion", "tlsMaxVersion")
	}
	return findings
}

func checkDexTLSOptions(src FileSource, root map[string]any) []Finding {
	web := dexNestedMap(root, "web")
	grpc := dexNestedMap(root, "grpc")
	return checkTLSOptions(src, web, grpc, web != nil, grpc != nil)
}

func checkDexGRPC(src FileSource, root map[string]any) []Finding {
	grpc := dexNestedMap(root, "grpc")
	if grpc == nil {
		return nil
	}
	var findings []Finding
	addr := dexString(grpc, "addr")
	cert := dexString(grpc, "tlsCert")
	key := dexString(grpc, "tlsKey")
	clientCA := dexString(grpc, "tlsClientCA")
	if (cert != "" || key != "") && addr == "" {
		findings = append(findings, newDexFinding(src, "dex/grpc", SeverityError,
			"gRPC TLS cert/key are set but grpc.addr is empty", "set grpc.addr to a listen address"))
	}
	if (cert != "") != (key != "") {
		findings = append(findings, newDexFinding(src, "dex/grpc", SeverityError,
			"gRPC TLS cert and key must be set together", "set both grpc.tlsCert and grpc.tlsKey, or neither"))
	}
	if clientCA != "" && cert == "" {
		findings = append(findings, newDexFinding(src, "dex/grpc", SeverityError,
			"grpc.tlsClientCA is set without grpc.tlsCert", "configure a gRPC server TLS cert before requiring a client CA"))
	}
	web := dexNestedMap(root, "web")
	if addr != "" && web != nil {
		if httpAddr := dexString(web, "http"); httpAddr != "" && addr == httpAddr {
			findings = append(findings, newDexFinding(src, "dex/grpc", SeverityError,
				fmt.Sprintf("grpc.addr %q matches web.http; gRPC must listen on a different address", addr),
				"use a separate port for grpc.addr"))
		}
		if httpsAddr := dexString(web, "https"); httpsAddr != "" && addr == httpsAddr {
			findings = append(findings, newDexFinding(src, "dex/grpc", SeverityError,
				fmt.Sprintf("grpc.addr %q matches web.https; gRPC must listen on a different address", addr),
				"use a separate port for grpc.addr"))
		}
	}
	return findings
}

var dexGrantTypes = map[string]bool{
	"authorization_code": true, "refresh_token": true, "client_credentials": true, "password": true, "implicit": true,
	"urn:ietf:params:oauth:grant-type:device_code": true, "urn:ietf:params:oauth:grant-type:token-exchange": true,
}

var dexResponseTypes = map[string]bool{
	"code": true, "id_token": true, "code id_token": true, "token": true, "code token": true,
	"id_token token": true, "code id_token token": true,
}

func checkDexOAuth2(src FileSource, root map[string]any) []Finding {
	oauth := dexNestedMap(root, "oauth2")
	if oauth == nil {
		return nil
	}
	var findings []Finding
	grants := dexList(oauth, "grantTypes")
	for _, g := range grants {
		if !dexGrantTypes[g] {
			findings = append(findings, newDexFinding(src, "dex/oauth2", SeverityError,
				fmt.Sprintf("oauth2.grantTypes contains unsupported grant %q", g), "use a supported OAuth2 grant type"))
		}
	}
	hasPassword := false
	for _, g := range grants {
		if g == "password" {
			hasPassword = true
		}
	}
	if hasPassword && dexString(oauth, "passwordConnector") == "" {
		findings = append(findings, newDexFinding(src, "dex/oauth2", SeverityError,
			"the password grant is enabled but oauth2.passwordConnector is empty",
			"set oauth2.passwordConnector to the connector ID that verifies passwords, or remove the password grant"))
	}
	for _, r := range dexList(oauth, "responseTypes") {
		if !dexResponseTypes[r] {
			findings = append(findings, newDexFinding(src, "dex/oauth2", SeverityError,
				fmt.Sprintf("oauth2.responseTypes contains unsupported response type %q", r),
				"use one of the supported OAuth2 response types"))
		}
	}
	if pkce := dexNestedMap(oauth, "pkce"); pkce != nil {
		for _, m := range dexList(pkce, "codeChallengeMethodsSupported") {
			if m != "S256" && m != "plain" {
				findings = append(findings, newDexFinding(src, "dex/oauth2", SeverityError,
					fmt.Sprintf("oauth2.pkce.codeChallengeMethodsSupported contains unsupported method %q", m),
					"use S256 or plain"))
			}
		}
	}
	return findings
}

func checkDexClients(src FileSource, root map[string]any) []Finding {
	v, ok := yamlGet(root, "staticClients")
	if !ok {
		return nil
	}
	list, ok := yamlList(v)
	if !ok {
		return []Finding{newDexFinding(src, "dex/clients", SeverityError,
			"staticClients must be a list", "define staticClients as a YAML list of client objects")}
	}
	var findings []Finding
	seen := map[string]bool{}
	for i, item := range list {
		client, ok := yamlMap(item)
		if !ok {
			findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
				fmt.Sprintf("staticClients[%d] is not an object", i), "define each client as a YAML mapping"))
			continue
		}
		id := dexString(client, "id")
		idEnv := dexString(client, "idEnv")
		label := id
		if label == "" {
			label = idEnv
		}
		if label == "" {
			findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
				fmt.Sprintf("staticClients[%d] has neither id nor idEnv", i), "set id or idEnv on every static client"))
		} else if id != "" {
			if seen[id] {
				findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
					fmt.Sprintf("staticClients has duplicate id %q", id), "give every static client a unique id"))
			}
			seen[id] = true
		}
		secret := dexString(client, "secret")
		secretEnv := dexString(client, "secretEnv")
		public := dexBool(client, "public")
		if !public && secret == "" && secretEnv == "" {
			findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
				fmt.Sprintf("static client %q is not public and has neither secret nor secretEnv", label),
				"set secret or secretEnv, or mark the client public: true"))
		}
		for _, uri := range dexList(client, "redirectURIs") {
			uri = strings.TrimSpace(uri)
			if uri == "" {
				findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
					fmt.Sprintf("static client %q has an empty redirect URI", label), "remove the empty entry or set a valid URI"))
				continue
			}
			if strings.HasPrefix(uri, "/") {
				continue
			}
			if !dexValidAbsoluteHTTP(uri) {
				findings = append(findings, newDexFinding(src, "dex/clients", SeverityError,
					fmt.Sprintf("static client %q has invalid redirect URI %q", label, uri),
					"use an absolute http(s) URL or a relative path starting with /"))
			}
		}
	}
	return findings
}

func checkDexConnectors(src FileSource, root map[string]any) []Finding {
	v, ok := yamlGet(root, "connectors")
	if !ok {
		return nil
	}
	list, ok := yamlList(v)
	if !ok {
		return []Finding{newDexFinding(src, "dex/connectors", SeverityError,
			"connectors must be a list", "define connectors as a YAML list of connector objects")}
	}
	var findings []Finding
	seen := map[string]bool{}
	for i, item := range list {
		conn, ok := yamlMap(item)
		if !ok {
			findings = append(findings, newDexFinding(src, "dex/connectors", SeverityError,
				fmt.Sprintf("connectors[%d] is not an object", i), "define each connector as a YAML mapping"))
			continue
		}
		id := dexString(conn, "id")
		typ := dexString(conn, "type")
		if typ == "" {
			findings = append(findings, newDexFinding(src, "dex/connectors", SeverityError,
				fmt.Sprintf("connectors[%d] has no type", i), "set the connector type, for example oidc or ldap"))
		}
		if id == "" {
			findings = append(findings, newDexFinding(src, "dex/connectors", SeverityError,
				fmt.Sprintf("connectors[%d] has no id", i), "give every connector a unique id"))
		} else if seen[id] {
			findings = append(findings, newDexFinding(src, "dex/connectors", SeverityError,
				fmt.Sprintf("connectors has duplicate id %q", id), "give every connector a unique id"))
		} else {
			seen[id] = true
		}
	}
	return findings
}
