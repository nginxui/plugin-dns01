package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	legolog "github.com/go-acme/lego/v5/log"
	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
	"github.com/sirupsen/logrus"

	"github.com/nginxui/plugin-dns01/catalog"
)

// inventedKey has characters every encoding writes differently.
const inventedKey = `Inv3nted+/Key&"Zq`

// interceptHTTP sends every HTTP connection to dial for the rest of the test,
// so that no provider reaches its vendor.
func interceptHTTP(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	t.Helper()
	previous := http.DefaultTransport
	transport := previous.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dial
	transport.TLSClientConfig.InsecureSkipVerify = true
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = previous
	})
}

// noSuchHost fails every connection the way an unknown name does.
func noSuchHost(_ context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
}

// echoServer answers every request with status code 403 and the request
// itself: the URL, the headers and the body.
func echoServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "refused %s %v %s", r.URL, r.Header, body)
	}))
	t.Cleanup(server.Close)
	return server
}

// presentError runs Present against a loopback resolver and returns the error
// the host gets.
func presentError(t *testing.T, provider string, config map[string]string) *protocol.Error {
	t.Helper()
	domain := "example.com"
	if provider == "freemyip" {
		// It only serves names below its own domain.
		domain = "example.freemyip.com"
	}
	resolver := startResolver(t, domain)
	useSystemResolver(t, resolver)
	h := New()
	h.SetSettings(Settings{RecursiveNameservers: []string{resolver.addr}})
	return protocolError(t, h.Present(t.Context(), sdk.DNS01Request{
		Provider: provider,
		Config:   config,
		Options:  map[string]any{protocol.DNS01OptionDisableCNAME: true},
		Domain:   domain,
		Token:    "token",
		KeyAuth:  "key-auth",
	}))
}

func protocolError(t *testing.T, err error) *protocol.Error {
	t.Helper()
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("err = %v, want a *protocol.Error", err)
	}
	return rpcErr
}

// assertNoCredential fails when a text holds a credential in a form a reader
// can decode. It does not use the code under test.
func assertNoCredential(t *testing.T, text string, secrets ...string) {
	t.Helper()
	unescaped := strings.NewReplacer(`\/`, "/", `\"`, `"`, `\u0026`, "&", "-", "+", "_", "/").Replace(text)
	if decoded, err := url.PathUnescape(unescaped); err == nil {
		unescaped = decoded
	}
	for _, secret := range secrets {
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret), html.EscapeString(secret)} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(form)) {
				t.Errorf("the message holds the credential as %q: %s", form, text)
			}
		}
		if strings.Contains(unescaped, secret) {
			t.Errorf("the message holds the credential with escapes: %s", text)
		}
		// The three ways a text in base64 can start within its group, without
		// the letters that depend on what stands around it.
		for shift := range 3 {
			encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", shift) + secret))
			core := encoded[4*((shift+2)/3) : len(encoded)-4]
			if strings.Contains(unescaped, core) {
				t.Errorf("the message holds the credential in base64: %s", text)
			}
		}
	}
}

func assertContains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("the message misses %q: %s", part, text)
		}
	}
}

// keyInURL lists providers that send the credential as a part of the URL.
var keyInURL = []struct {
	provider, host, secret string
	config                 map[string]string
}{
	{"axelname", "my.axelname.ru", "AXELNAME_TOKEN", map[string]string{"AXELNAME_NICKNAME": "user"}},
	{"beget", "api.beget.com", "BEGET_PASSWORD", map[string]string{"BEGET_USERNAME": "user"}},
	{"bluecat", "bam.example.com", "BLUECAT_PASSWORD", map[string]string{
		"BLUECAT_SERVER_URL": "https://bam.example.com", "BLUECAT_USER_NAME": "user",
		"BLUECAT_CONFIG_NAME": "config", "BLUECAT_DNS_VIEW": "view",
	}},
	{"cloudns", "api.cloudns.net", "CLOUDNS_AUTH_PASSWORD", map[string]string{"CLOUDNS_AUTH_ID": "user"}},
	{"ddnss", "ddnss.de", "DDNSS_KEY", nil},
	{"dinahosting", "dinahosting.com", "DINAHOSTING_PASSWORD", map[string]string{"DINAHOSTING_USERNAME": "user"}},
	{"dode", "my.do.de", "DODE_TOKEN", nil},
	{"dreamhost", "api.dreamhost.com", "DREAMHOST_API_KEY", nil},
	{"duckdns", "www.duckdns.org", "DUCKDNS_TOKEN", nil},
	{"dyndnsfree", "dynup.de", "DYNDNSFREE_PASSWORD", map[string]string{"DYNDNSFREE_USERNAME": "user"}},
	{"epik", "usersapiv2.epik.com", "EPIK_SIGNATURE", nil},
	{"freemyip", "freemyip.com", "FREEMYIP_TOKEN", nil},
	{"namecheap", "api.namecheap.com", "NAMECHEAP_API_KEY", map[string]string{"NAMECHEAP_API_USER": "user"}},
	{"namesilo", "www.namesilo.com", "NAMESILO_API_KEY", nil},
	{"rimuhosting", "rimuhosting.com", "RIMUHOSTING_API_KEY", nil},
	{"selfhostde", "selfhost.de", "SELFHOSTDE_PASSWORD", map[string]string{
		"SELFHOSTDE_USERNAME": "user", "SELFHOSTDE_RECORDS_MAPPING": "_acme-challenge.example.com:123",
	}},
	{"todaynic", "todapi.now.cn", "TODAYNIC_API_KEY", map[string]string{"TODAYNIC_AUTH_USER_ID": "user"}},
	{"zonomi", "zonomi.com", "ZONOMI_API_KEY", nil},
}

func TestRequestErrorsHoldNoCredentials(t *testing.T) {
	server := echoServer(t)
	toServer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	refused := func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}

	for _, tt := range keyInURL {
		config := map[string]string{tt.secret: inventedKey}
		for key, value := range tt.config {
			config[key] = value
		}
		t.Run(tt.provider, func(t *testing.T) {
			for reason, fail := range map[string]func(context.Context, string, string) (net.Conn, error){
				"no such host": noSuchHost, "connection refused": refused,
			} {
				interceptHTTP(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
					if strings.HasPrefix(addr, "dynamicdns.park-your-domain.com:") {
						// namecheap asks for the address of this host first.
						return toServer(ctx, network, addr)
					}
					return fail(ctx, network, addr)
				})
				err := presentError(t, tt.provider, config)
				if err.Code != protocol.CodeInternalError {
					t.Errorf("code = %d", err.Code)
				}
				assertNoCredential(t, err.Message, inventedKey)
				assertContains(t, err.Message, tt.host, reason)
			}

			interceptHTTP(t, toServer)
			assertNoCredential(t, presentError(t, tt.provider, config).Message, inventedKey)
		})
	}
}

// TestAnswersHoldNoCredentials lets the service repeat what it was sent.
func TestAnswersHoldNoCredentials(t *testing.T) {
	server := echoServer(t)
	interceptHTTP(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	})
	tests := []struct {
		name, provider, secret string
		config                 map[string]string
	}{
		{"header", "digitalocean", "DO_AUTH_TOKEN", nil},
		{"basic authentication", "httpreq", "HTTPREQ_PASSWORD", map[string]string{"HTTPREQ_USERNAME": "user", "HTTPREQ_ENDPOINT": "https://dns.example.com"}},
		{"body", "infomaniak", "INFOMANIAK_ACCESS_TOKEN", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]string{tt.secret: inventedKey}
			for key, value := range tt.config {
				config[key] = value
			}
			err := presentError(t, tt.provider, config)
			assertNoCredential(t, err.Message, inventedKey)
			assertContains(t, err.Message, tt.provider, "403")
		})
	}
}

func TestConfigErrorsHoldNoCredentials(t *testing.T) {
	const wrong = "Inv3ntedWr0ngValue_Zq"
	tests := []struct {
		provider, field string
		config          map[string]string
	}{
		{"hurricane", "HURRICANE_TOKENS", nil},
		{"dnshomede", "DNSHOMEDE_CREDENTIALS", nil},
		{"syse", "SYSE_CREDENTIALS", nil},
		{"myaddr", "MYADDR_PRIVATE_KEYS_MAPPING", nil},
		{"scaleway", "SCW_SECRET_KEY", map[string]string{"SCW_ACCESS_KEY": "SCWXXXXXXXXXXXXXXXXX", "SCW_PROJECT_ID": "11111111-1111-1111-1111-111111111111"}},
		{"oraclecloud", "OCI_PRIVATE_KEY", map[string]string{
			"OCI_COMPARTMENT_OCID": "ocid1.compartment", "OCI_REGION": "us-phoenix-1", "OCI_TENANCY_OCID": "ocid1.tenancy",
			"OCI_USER_OCID": "ocid1.user", "OCI_FINGERPRINT": "00:00",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			config := map[string]string{tt.field: wrong}
			for key, value := range tt.config {
				config[key] = value
			}
			h := New()
			_, optionsErr := h.Options(t.Context(), protocol.DNS01OptionsParams{Provider: tt.provider, Config: config})
			for name, err := range map[string]error{
				"validate": h.Validate(t.Context(), tt.provider, config),
				"options":  optionsErr,
				"present":  h.Present(t.Context(), sdk.DNS01Request{Provider: tt.provider, Config: config, Domain: "example.com"}),
			} {
				rpcErr := protocolError(t, err)
				if rpcErr.Code != protocol.CodeInvalidConfig {
					t.Errorf("%s: code = %d", name, rpcErr.Code)
				}
				if data, ok := rpcErr.Data.(protocol.InvalidConfigData); !ok || data.Field != tt.field {
					t.Errorf("%s: data = %#v, want the field %s", name, rpcErr.Data, tt.field)
				}
				assertNoCredential(t, rpcErr.Message, wrong)
				assertContains(t, rpcErr.Message, tt.provider, redacted)
			}
		})
	}

	t.Run("part of a list", func(t *testing.T) {
		err := protocolError(t, New().Validate(t.Context(), "hurricane", map[string]string{
			"HURRICANE_TOKENS": "example.com:first1,example.org:se:cond,example.net:x,y",
		}))
		assertNoCredential(t, err.Message, "first1", "se:cond")
		assertContains(t, err.Message, "hurricane")
	})
}

// TestCleanUpErrorsHoldNoCredentials covers the second request of a challenge.
func TestCleanUpErrorsHoldNoCredentials(t *testing.T) {
	interceptHTTP(t, noSuchHost)
	resolver := startResolver(t, "example.com")
	useSystemResolver(t, resolver)
	err := protocolError(t, New().CleanUp(t.Context(), sdk.DNS01Request{
		Provider: "duckdns", Config: map[string]string{"DUCKDNS_TOKEN": inventedKey},
		Options: map[string]any{protocol.DNS01OptionDisableCNAME: true}, Domain: "example.com",
	}))
	assertNoCredential(t, err.Message, inventedKey)
	assertContains(t, err.Message, "duckdns", "no such host")
}

// credentialsOf returns the credentials of a configuration as a call sees them.
func credentialsOf(t *testing.T, code string, config map[string]string) credentials {
	t.Helper()
	cfg, ok := catalog.Get(code)
	if !ok {
		t.Fatalf("%s is not in the catalog", code)
	}
	envMu.Lock()
	defer envMu.Unlock()
	scope := newEnvScope(cfg)
	defer scope.CleanEnv()
	if err := scope.SetEnv(config); err != nil {
		t.Fatal(err)
	}
	return exportedCredentials(cfg)
}

func TestRedactEncodedForms(t *testing.T) {
	c := credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": `"` + strings.ReplaceAll(inventedKey, `"`, `\"`) + `"`})
	basic := base64.StdEncoding.EncodeToString([]byte("user:" + inventedKey))
	for name, form := range map[string]string{
		"plain":            inventedKey,
		"other case":       strings.ToUpper(inventedKey),
		"query":            url.QueryEscape(inventedKey),
		"lower case hex":   strings.ToLower(url.QueryEscape(inventedKey)),
		"path":             url.PathEscape(inventedKey),
		"twice encoded":    url.QueryEscape(url.QueryEscape(inventedKey)),
		"JSON":             `Inv3nted+\/Key\u0026\"Zq`,
		"HTML":             html.EscapeString(inventedKey),
		"base64":           base64.StdEncoding.EncodeToString([]byte(inventedKey)),
		"base64 for URLs":  base64.RawURLEncoding.EncodeToString([]byte(inventedKey)),
		"Basic":            "Basic " + basic,
		"Basic, encoded":   "Basic " + url.QueryEscape(basic),
		"Basic of OAuth":   "Basic " + base64.StdEncoding.EncodeToString([]byte("id:"+url.QueryEscape(inventedKey))),
		"long escapes":     `Inv3nted\U0000002B/Key\U00000026\U00000022Zq`,
		"plus as a space":  strings.ReplaceAll(inventedKey, "+", " "),
		"behind a path":    "/v1/x" + base64.RawURLEncoding.EncodeToString([]byte("user:"+inventedKey)),
		"login of address": "https://user:" + url.PathEscape(inventedKey) + "@api.example.com/v1",
	} {
		t.Run(name, func(t *testing.T) {
			text := c.message("duckdns", "publishing the record", errors.New("duckdns: status code: 403: é "+form+" refused"))
			assertNoCredential(t, text, inventedKey)
			assertContains(t, text, "duckdns", "403")
			if decoded, err := url.QueryUnescape(text); err == nil {
				assertNoCredential(t, decoded, inventedKey)
			}
		})
	}
}

func TestShortCredentialHidesTheMessage(t *testing.T) {
	c := credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": "k7"})

	err := fmt.Errorf("duckdns: %w", &url.Error{Op: "Get", URL: "https://www.duckdns.org/update?token=k7", Err: &net.DNSError{Err: "no such host", Name: "k7.example", IsNotFound: true}})
	want := "duckdns: publishing the record failed (no such host, host www.duckdns.org); the full message is left out because it may repeat a credential"
	if got := c.message("duckdns", "publishing the record", err); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}

	// Not even the host stays when the credential is a part of it.
	c = credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": "org"})
	if got := c.message("duckdns", "publishing the record", err); strings.Contains(got, "duckdns.org") {
		t.Errorf("message = %q", got)
	}

	// A message without the credential is left alone, and so is one whose
	// words only look like base64.
	c = credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": "k7"})
	const other = "duckdns: unable to communicate with the API server: connection refused"
	if got := c.message("duckdns", "publishing the record", errors.New(other)); got != other {
		t.Errorf("message = %q", got)
	}
}

func TestMessagesStayReadable(t *testing.T) {
	c := credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": inventedKey})
	for text, want := range map[string]string{
		`could not find zone for domain "example.com": [fqdn=_acme-challenge.example.com.] NXDOMAIN`:                                                   "",
		"unexpected status code: [status code: 503] body: upstream unavailable":                                                                        "",
		`Get "https://www.duckdns.org/update?clear=false&domains=com&token=Inv3nted%2B%2FKey%26%22Zq": dial tcp: lookup www.duckdns.org: no such host`: `Get "https://www.duckdns.org/update?***": dial tcp: lookup www.duckdns.org: no such host`,
		"returned (KO), used url [https://www.duckdns.org/update?token=other].":                                                                        "returned (KO), used url [https://www.duckdns.org/update?***].",
		`Get "https://user:***@api.example.com:8443/v1/zones": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`:             `Get "https://***@api.example.com:8443/v1/zones": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
		"the token Inv3nted+/Key&\"Zq is not valid":                                                                                                    "the token *** is not valid",
	} {
		if want == "" {
			want = text
		}
		if got := c.message("duckdns", "publishing the record", errors.New(text)); got != want {
			t.Errorf("message = %q, want %q", got, want)
		}
	}
}

func TestCredentialsOfConfiguration(t *testing.T) {
	document := `{"type":"service_account","project_id":"example-project","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvInv3ntedLineOne\nSecondInv3ntedLine22\n-----END PRIVATE KEY-----\n","client_email":"robot@example.com","token_uri":"https://oauth2.example.com/token"}`
	unpadded := base64.RawURLEncoding.EncodeToString([]byte(document))
	tests := []struct {
		name, provider, text, want string
		config                     map[string]string
	}{
		{"private key in a document", "gcloud", "bad key SecondInv3ntedLine22 of robot@example.com", "bad key *** of robot@example.com",
			map[string]string{"GCE_SERVICE_ACCOUNT": document}},
		{"names and zones stay", "hurricane", "wrong key s3cr for example.com", "wrong key *** for example.com",
			map[string]string{"HURRICANE_TOKENS": "example.com:s3cr"}},
		{"encoded document", "yandexcloud", "bad key SecondInv3ntedLine22", "bad key ***",
			map[string]string{"YANDEX_CLOUD_IAM_TOKEN": unpadded}},
		{"key with escaped line ends", "oraclecloud", "bad key SecondInv3ntedLine22.", "bad key ***.",
			map[string]string{"OCI_PRIVATE_KEY": `-----BEGIN PRIVATE KEY-----\r\nSecondInv3ntedLine22\r\n-----END PRIVATE KEY-----`}},
		{"list with words", "hurricane", "hurricane: incorrect pair: example.com sesame", "hurricane: incorrect pair: ***",
			map[string]string{"HURRICANE_TOKENS": "example.com sesame,example.org:abcdef"}},
		{"names of a list stay", "myaddr", "homeserver: incorrect pair: homeserver:sesame:x", "homeserver: incorrect pair: homeserver:***",
			map[string]string{"MYADDR_PRIVATE_KEYS_MAPPING": "homeserver:sesame:x,work2024:abcdef"}},
		{"words of a passphrase", "httpreq", "failed to verify certificate: x509", "failed to verify certificate: x509",
			map[string]string{"HTTPREQ_PASSWORD": "correct horse certificate"}},
		{"numbers stay", "duckdns", "expired at 2024-01-02", "expired at 2024-01-02",
			map[string]string{"DUCKDNS_TOKEN": "Summer.2024"}},
		{"part of a word", "duckdns", "duckdns: refused", "duckdns: publishing the record failed; the full message is left out because it may repeat a credential",
			map[string]string{"DUCKDNS_TOKEN": "duck"}},
		{"address without a scheme", "httpreq", `Post "user:pa55w0rd@dns.example.com": unsupported protocol scheme "user"`, `Post "user:***@dns.example.com": unsupported protocol scheme "user"`,
			map[string]string{"HTTPREQ_ENDPOINT": "user:pa55w0rd@dns.example.com"}},
		{"password that starts with a slash", "httpreq", `Post "http://admin/Sup3rSecretPw@dns.example.com/present": no such host`, `Post "http://***@dns.example.com/present": no such host`,
			map[string]string{"HTTPREQ_ENDPOINT": "http://admin:/Sup3rSecretPw@dns.example.com"}},
		{"password that starts like a port", "httpreq", `Post "http://admin:2024/Sup3rSecretPw@dns.example.com/present": timeout`, `Post "http://***@dns.example.com/present": timeout`,
			map[string]string{"HTTPREQ_ENDPOINT": "http://admin:2024/Sup3rSecretPw@dns.example.com"}},
		{"password with an at sign and a slash", "httpreq", `Post "http://admin:***@Pass/word99@dns.example.com/present": lookup Pass: no such host`, `Post "http://***@***/***@dns.example.com/present": lookup ***: no such host`,
			map[string]string{"HTTPREQ_ENDPOINT": "http://admin:Secr3tAA@Pass/word99@dns.example.com"}},
		{"ordinary address", "httpreq", `Post "https://dns.example.com:8443/v1/present": no such host`, `Post "https://dns.example.com:8443/v1/present": no such host`,
			map[string]string{"HTTPREQ_ENDPOINT": "https://dns.example.com:8443/v1"}},
		{"address with a broken scheme", "httpreq", `Post "https:/user:pa55w0rd@dns.example.com/present": no Host`, `Post "https:/user:***@dns.example.com/present": no Host`,
			map[string]string{"HTTPREQ_ENDPOINT": "https:/user:pa55w0rd@dns.example.com"}},
		{"token as the user name", "httpreq", "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("k7tok3n:")), "Authorization: Basic ***=",
			map[string]string{"HTTPREQ_ENDPOINT": "https://k7tok3n:@dns.example.com"}},
		{"half of a key", "duckdns", "unknown secret Inv3ntedHalf", "unknown secret ***",
			map[string]string{"DUCKDNS_TOKEN": "prefix.Inv3ntedHalf"}},
		{"password inside an address", "httpreq", `parse "https://user:pa55/w0rd@dns.example.com": invalid port ":pa55" after host`, `parse "https://***@dns.example.com": invalid port ":***" after host`,
			map[string]string{"HTTPREQ_ENDPOINT": "https://user:pa55/w0rd@dns.example.com"}},
		{"identifiers stay", "alidns", "AccessKey LTAI5tExample of cn-hangzhou, key *** not found", "AccessKey LTAI5tExample of cn-hangzhou, key *** not found",
			map[string]string{"ALICLOUD_ACCESS_KEY": "LTAI5tExample", "ALICLOUD_SECRET_KEY": inventedKey, "ALICLOUD_REGION_ID": "cn-hangzhou"}},
		{"one credential inside another", "cloudflare", "tokens Inv3ntedAAAA and Inv3ntedAAAABBBB", "tokens *** and ***",
			map[string]string{"CF_DNS_API_TOKEN": "Inv3ntedAAAA", "CF_ZONE_API_TOKEN": "Inv3ntedAAAABBBB"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := credentialsOf(t, tt.provider, tt.config).message(tt.provider, "publishing the record", errors.New(tt.text)); got != tt.want {
				t.Errorf("message = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLongMessageIsLeftOut(t *testing.T) {
	c := credentialsOf(t, "duckdns", map[string]string{"DUCKDNS_TOKEN": inventedKey})
	got := c.message("duckdns", "publishing the record", fmt.Errorf("status code: 502 body: %s: %w", strings.Repeat("x ", maxText), context.DeadlineExceeded))
	if len(got) > 200 {
		t.Fatalf("the message has %d bytes", len(got))
	}
	assertContains(t, got, "timeout", "status code 502")
}

func TestLogLinesHoldNoCredentials(t *testing.T) {
	envMu.Lock()
	defer envMu.Unlock()

	var std bytes.Buffer
	previous := stdlog.Writer()
	stdlog.SetOutput(&std)
	defer stdlog.SetOutput(previous)
	previousStderr := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	defer func() { os.Stderr = previousStderr }()
	previousLego := legolog.Default()

	restore := redactLogs("duckdns", credentials{{field: "DUCKDNS_TOKEN", text: inventedKey}, {field: "OTHER", text: "k7"}})
	failure := errors.New(`Get "https://www.duckdns.org/update?token=` + url.QueryEscape(inventedKey) + `": no such host`)
	legolog.Warn("duckdns: failed", legolog.ErrorAttr(failure), slog.String("token", inventedKey))
	legolog.Warn("the key k7 is short")
	stdlog.Printf("client: %v", failure)
	restore()

	_ = write.Close()
	lego, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{string(lego), std.String()} {
		assertNoCredential(t, text, inventedKey)
		assertContains(t, text, "www.duckdns.org", "no such host")
	}
	if strings.Contains(string(lego), "k7") || strings.Count(string(lego), "\n") != 2 {
		t.Errorf("log = %q", lego)
	}
	if legolog.Default() != previousLego || stdlog.Writer() != &std {
		t.Error("the loggers were not put back")
	}
}

// TestCallsRedactLogs makes sure that a call covers what the provider code logs
// and prints.
func TestCallsRedactLogs(t *testing.T) {
	var std bytes.Buffer
	previous := stdlog.Writer()
	stdlog.SetOutput(&std)
	defer stdlog.SetOutput(previous)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStdout := os.Stdout
	os.Stdout = write
	defer func() { os.Stdout = previousStdout }()

	// pointdns prints the answer.
	server := echoServer(t)
	interceptHTTP(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	})
	printed := presentError(t, "pointdns", map[string]string{"POINTDNS_USERNAME": "user", "POINTDNS_PASSWORD": inventedKey})
	assertNoCredential(t, printed.Message, inventedKey)
	assertContains(t, printed.Message, "pointdns", "403")

	// infoblox logs the address it cannot parse. It never connects.
	logged := presentError(t, "infoblox", map[string]string{
		"INFOBLOX_HOST": "user:pa55w0rdInv@dns.example.com", "INFOBLOX_USERNAME": "user", "INFOBLOX_PASSWORD": inventedKey,
	})
	assertNoCredential(t, logged.Message, "pa55w0rdInv", inventedKey)

	// bindman logs through logrus. Nothing listens on this address.
	var viaLogrus bytes.Buffer
	previousLogrus := logrus.StandardLogger().Out
	logrus.SetOutput(&viaLogrus)
	defer logrus.SetOutput(previousLogrus)
	refused := presentError(t, "bindman", map[string]string{"BINDMAN_MANAGER_ADDRESS": "http://Inv3ntedT0kenZq@127.0.0.1:1"})
	assertNoCredential(t, refused.Message, "Inv3ntedT0kenZq")
	if viaLogrus.Len() == 0 {
		t.Error("bindman logged nothing, so this test covers nothing")
	}
	assertNoCredential(t, viaLogrus.String(), "Inv3ntedT0kenZq")

	os.Stdout = previousStdout
	_ = write.Close()
	stdout, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	assertNoCredential(t, string(stdout), inventedKey, "pa55w0rdInv")
	if std.Len() == 0 {
		t.Error("infoblox logged nothing, so this test covers nothing")
	}
	assertNoCredential(t, std.String(), "pa55w0rdInv", inventedKey)
}

// captureOutput returns what is written to stdout, stderr and the standard log
// while run runs.
func captureOutput(t *testing.T, run func()) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	stdout, stderr, std := os.Stdout, os.Stderr, stdlog.Writer()
	os.Stdout, os.Stderr = file, file
	stdlog.SetOutput(file)
	defer func() {
		os.Stdout, os.Stderr = stdout, stderr
		stdlog.SetOutput(std)
	}()
	run()
	output, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(output)
}

// writeProgram writes a shell script that prints on stdout and stderr.
func writeProgram(t *testing.T, code int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	script := fmt.Sprintf("#!/bin/sh\necho Inv3ntedMarkerOut\necho 'dns01: Inv3ntedMarkerErr key=value' >&2\nexit %d\n", code)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecProgramOutputIsDropped(t *testing.T) {
	for _, code := range []int{0, 3} {
		t.Run(fmt.Sprintf("exit code %d", code), func(t *testing.T) {
			req := sdk.DNS01Request{
				Provider: "exec", Config: map[string]string{"EXEC_PATH": writeProgram(t, code)},
				Options: map[string]any{protocol.DNS01OptionDisableCNAME: true},
				Domain:  "example.com", Token: "token", KeyAuth: "key-auth",
			}
			h := New()
			for name, call := range map[string]func(context.Context, sdk.DNS01Request) error{"present": h.Present, "cleanup": h.CleanUp} {
				var err error
				output := captureOutput(t, func() { err = call(t.Context(), req) })
				if strings.Contains(output, "Inv3ntedMarker") {
					t.Errorf("%s: the log holds the output of the program: %s", name, output)
				}
				if code == 0 {
					if err != nil {
						t.Errorf("%s: %v", name, err)
					}
					continue
				}
				message := protocolError(t, err).Message
				if strings.Contains(message, "Inv3ntedMarker") {
					t.Errorf("%s: the error holds the output of the program: %s", name, message)
				}
				assertContains(t, message, "exec", "exit status 3")
			}
		})
	}
}

// TestCredentialProgramOutputIsDropped runs the credential_process of an AWS
// profile. Without credentials no request is sent.
func TestCredentialProgramOutputIsDropped(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte("[default]\nregion = us-east-1\ncredential_process = "+writeProgram(t, 0)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"} {
		t.Setenv(key, "")
	}
	t.Setenv("AWS_CONFIG_FILE", config)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	var err *protocol.Error
	output := captureOutput(t, func() { err = presentError(t, "route53", map[string]string{"AWS_REGION": "us-east-1"}) })
	if strings.Contains(output+err.Message, "Inv3ntedMarker") {
		t.Errorf("the output of the program is in the log or the error: %s\n%s", output, err.Message)
	}
	assertContains(t, err.Message, "route53", "process output")
}

func TestLegoLinesOfExecStay(t *testing.T) {
	envMu.Lock()
	defer envMu.Unlock()
	output := captureOutput(t, func() {
		defer redactLogs("exec", nil)()
		legolog.Info("dns01: Found CNAME entry.", slog.String("cname", "target.example.com"))
		legolog.Info("Inv3ntedMarkerOut")
	})
	assertContains(t, output, "Found CNAME entry", "target.example.com")
	if strings.Contains(output, "Inv3ntedMarker") {
		t.Errorf("log = %s", output)
	}
}

func TestProgramOutputInErrors(t *testing.T) {
	const (
		left = "(program output left out)"
		help = ". To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#azure-cli"
		cut  = ". To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#***"
	)
	for text, want := range map[string]string{
		"azuredns: AzureCLICredential: ERROR: marker\nmore marker" + help: "azuredns: AzureCLICredential: " + left + cut,
		"azuredns: AzureCLICredential: exit status 7" + help:              "azuredns: AzureCLICredential: exit status 7" + cut,
		"DefaultAzureCredential: failed to acquire a token.\nAttempted credentials:" +
			"\n\tAzureCLICredential: marker 1\n\t\tAzureCLICredential: marker 1b" + help +
			"\n\tAzureDeveloperCLICredential: marker 2" + help +
			"\n\tAzurePowerShellCredential: marker 3" + help: "DefaultAzureCredential: failed to acquire a token.\nAttempted credentials:" +
			"\n\tAzureCLICredential: " + left + cut +
			"\n\tAzureDeveloperCLICredential: " + left + cut +
			"\n\tAzurePowerShellCredential: " + left + cut,
		"\nAttempted credentials:\n\tAzureCLICredential: executable not found on path\n\tAzureDeveloperCLICredential: marker": "\nAttempted credentials:\n\tAzureCLICredential: executable not found on path\n\tAzureDeveloperCLICredential: " + left,
		// Without a list the output is not indented, whatever it looks like.
		"AzureCLICredential: ERROR: marker\n\tmarker\n\nmarker" + help:                                                   "AzureCLICredential: " + left + cut,
		"AzureCLICredential: ERROR\n\tOtherCredential: marker" + help:                                                    "AzureCLICredential: " + left + cut,
		"AzureCLICredential: ERROR\nAttempted credentials:\n\tAzureCLICredential: exit status 1\n\tOther: marker" + help: "AzureCLICredential: " + left + cut,
		"AzureCLICredential: ERROR" + help + "\n\tmarker" + help:                                                         "AzureCLICredential: " + left + cut,
		"AzureCLICredential: ERROR. To troubleshoot, visit https://aka.ms/marker" + help:                                 "AzureCLICredential: " + left + cut,
		"AzureCLICredential: exit status 1\n\tmarker" + help:                                                             "AzureCLICredential: " + left + cut,
		// In a list the client indents it, whatever it looks like.
		"x\nAttempted credentials:\n\tAzureCLICredential: ERROR\n\t\t\tmarker\n\t\tOtherCredential: marker" + help + "\n\t\tmarker" + help +
			"\n\tManagedIdentityCredential: not available": "x\nAttempted credentials:\n\tAzureCLICredential: " + left + cut + "\n\tManagedIdentityCredential: not available",
		"parse failed of process output: marker\nmarker, error: invalid character 'm'":      "parse failed of process output: " + left + ", error: invalid character 'm'",
		`credentials: unable to parse "response": marker`:                                   `credentials: unable to parse "response": ` + left,
		"oauth2/google/externalaccount: unable to parse response\nResponse: marker\nmarker": "oauth2/google/externalaccount: unable to parse response\nResponse: " + left,
		"credentials: response contains unsuccessful response: (401) marker":                "credentials: response contains unsuccessful response: " + left,
		"unable to parse credential type: unexpected end of JSON input":                     "unable to parse credential type: unexpected end of JSON input",
	} {
		got := credentials(nil).message("x", "publishing the record", errors.New(text))
		if got != want {
			t.Errorf("message = %q, want %q", got, want)
		}

		// A log line with such an output is left out as a whole.
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(redactingWriter{&log, nil}, nil)).Warn("failed", legolog.ErrorAttr(errors.New(text)))
		if strings.Contains(log.String(), "marker") || strings.Count(log.String(), "\n") != 1 {
			t.Errorf("log = %q", log.String())
		}
	}
}

// TestAzureToolOutputIsDropped lets the client run fake tools. None of them
// gives a token, so no request is sent.
func TestAzureToolOutputIsDropped(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
printf 'ERROR: Inv3ntedMarker1\n\tInv3ntedMarker2\n\n\tOtherCredential: Inv3ntedMarker3\n' >&2
printf 'Attempted credentials:\n\tAzureCLICredential: exit status 1\n\tInv3ntedMarker4\n' >&2
printf 'To troubleshoot, visit https://aka.ms/Inv3ntedMarker5\nInv3ntedMarker6' >&2
exit 7
`
	for _, tool := range []string{"az", "azd", "pwsh"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	// Leaves out the managed identity, which would ask the network.
	t.Setenv("AZURE_TOKEN_CREDENTIALS", "dev")

	for name, tt := range map[string]struct {
		config map[string]string
		want   []string
	}{
		"one tool":   {map[string]string{"AZURE_AUTH_METHOD": "cli"}, []string{"AzureCLICredential: (program output left out)"}},
		"every tool": {map[string]string{}, []string{"AzureCLICredential: (program", "AzureDeveloperCLICredential: (program"}},
	} {
		t.Run(name, func(t *testing.T) {
			var err *protocol.Error
			output := captureOutput(t, func() { err = presentError(t, "azuredns", tt.config) })
			if strings.Contains(output+err.Message, "Inv3ntedMarker") {
				t.Errorf("the output of a tool is in the log or the error: %s\n%s", output, err.Message)
			}
			assertContains(t, err.Message, tt.want...)
		})
	}
}
