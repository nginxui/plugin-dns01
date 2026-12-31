// Package provider bridges the nginx-ui dns01 capability onto lego's DNS
// providers. lego configures a provider from process environment variables and
// finds the zone through a process wide DNS client, so every call here takes a
// package wide lock, exports the user's configuration, points the DNS client at
// the configured resolvers, runs the provider and restores the previous state.
package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	dnsproviders "github.com/go-acme/lego/v5/providers/dns"
	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/nginxui/plugin-dns01/catalog"
	"github.com/nginxui/plugin-dns01/check"
)

// envDisableCNAME makes lego stop following CNAMEs when deriving the
// challenge record.
const envDisableCNAME = "LEGO_DISABLE_CNAME_SUPPORT"

// envMu serializes every call that touches the process environment or lego's
// default DNS client, and every call that runs lego provider code, which reads
// both.
var envMu sync.Mutex

// sequentialProvider is lego's unexported interface for providers that must
// solve one challenge at a time.
type sequentialProvider interface {
	Sequential() time.Duration
}

// Settings are the plugin settings the host pushes on configure.
type Settings struct {
	// RecursiveNameservers are queried for the zone lookup the providers do
	// when they present and clean up a record, and during the propagation
	// check. Empty means the system resolvers.
	RecursiveNameservers []string
	// DefaultPropagationTimeout applies to providers that do not report a
	// timeout of their own. Zero means lego's default.
	DefaultPropagationTimeout time.Duration
}

// presentedTTL bounds how long the provider that published a record is kept
// for the cleanup of that record. lego cleans up right after the validation,
// well within this, so the bound only stops a missed cleanup from leaking.
const presentedTTL = 6 * time.Hour

// Handler implements the dns01 capability on top of lego.
type Handler struct {
	mu         sync.RWMutex
	settings   Settings
	configured bool

	// presented keeps the provider of every record Present published until
	// CleanUp removes it. Many lego providers remember the vendor's record ID
	// in memory during Present and cannot delete the record without it.
	presentedMu sync.Mutex
	presented   map[presentedKey]presentedEntry
}

// presentedKey names one published challenge record.
type presentedKey struct {
	provider    string
	fingerprint string
	domain      string
	token       string
	keyAuth     string
}

type presentedEntry struct {
	provider challenge.Provider
	expires  time.Time
}

// New builds a handler with lego's defaults.
func New() *Handler { return &Handler{} }

// SetSettings replaces the settings the handler uses for later calls.
func (h *Handler) SetSettings(s Settings) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.settings = s
	h.configured = true
}

// Settings returns the settings set through SetSettings.
func (h *Handler) Settings() Settings {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.settings
}

// settingsFor returns the settings to use for one call. It prefers what
// plugin.configure pushed and falls back to the handshake settings the host
// client carries, so a plugin that was only initialized still honours them.
func (h *Handler) settingsFor(ctx context.Context) Settings {
	h.mu.RLock()
	configured, s := h.configured, h.settings
	h.mu.RUnlock()

	if configured {
		return s
	}
	if host := sdk.HostFromContext(ctx); host != nil {
		return ParseSettings(host.Settings())
	}
	return s
}

// ParseSettings maps the raw settings map onto the typed struct.
func ParseSettings(raw map[string]any) Settings {
	var s Settings

	if v, ok := raw["recursive_nameservers"]; ok {
		s.RecursiveNameservers = parseNameservers(v)
	}
	if v, ok := raw["default_propagation_timeout_seconds"]; ok {
		if seconds := toSeconds(v); seconds > 0 {
			s.DefaultPropagationTimeout = time.Duration(seconds) * time.Second
		}
	}
	return s
}

// parseNameservers accepts the list setting (a JSON array of strings) and the
// older comma separated string.
func parseNameservers(v any) []string {
	switch value := v.(type) {
	case nil:
		return nil
	case string:
		return splitNameservers(value)
	case []string:
		return appendNameservers(nil, value...)
	case []any:
		var out []string
		for _, item := range value {
			if str, ok := item.(string); ok {
				out = appendNameservers(out, str)
			}
		}
		return out
	default:
		return splitNameservers(fmt.Sprint(value))
	}
}

// appendNameservers adds the trimmed, non empty entries. An entry may itself
// hold a comma separated list.
func appendNameservers(out []string, entries ...string) []string {
	for _, entry := range entries {
		out = append(out, splitNameservers(entry)...)
	}
	return out
}

func splitNameservers(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func toSeconds(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0
		}
		return parsed
	default:
		return 0
	}
}

// Present publishes the challenge record through the vendor API.
func (h *Handler) Present(ctx context.Context, req sdk.DNS01Request) error {
	return h.solve(ctx, req, true)
}

// CleanUp removes the record Present published.
func (h *Handler) CleanUp(ctx context.Context, req sdk.DNS01Request) error {
	return h.solve(ctx, req, false)
}

func (h *Handler) solve(ctx context.Context, req sdk.DNS01Request, present bool) error {
	cfg, ok := catalog.Get(req.Provider)
	if !ok {
		return sdk.InvalidConfig("provider", "unknown DNS provider: "+req.Provider)
	}

	envMu.Lock()
	defer envMu.Unlock()

	scope := newEnvScope(cfg)
	defer scope.CleanEnv()

	if err := scope.SetEnv(req.Config); err != nil {
		return sdk.Internal("could not export the provider configuration: " + err.Error())
	}
	if err := applyCNAMEOption(scope, req.Options); err != nil {
		return sdk.Internal(err.Error())
	}
	secrets := exportedCredentials(cfg)
	defer redactLogs(cfg.Code, secrets)()

	// Set before the provider is built: some providers bind the default
	// client's zone lookup in their constructor.
	restoreDNSClient := useRecursiveNameservers(h.settingsFor(ctx).RecursiveNameservers)
	defer restoreDNSClient()

	key := newPresentedKey(req)

	// The cleanup goes through the provider that published the record, which
	// may hold the record ID. A fresh one is the fallback when that provider is
	// gone, for example because the plugin restarted in between.
	var p challenge.Provider
	if !present && !req.DryRun {
		p = h.takePresented(key)
	}
	if p == nil {
		var err error
		p, err = dnsproviders.NewDNSChallengeProviderByName(req.Provider)
		if err != nil {
			return configError(cfg, req.Config, secrets, err)
		}
	}

	if req.DryRun {
		// The shapes are valid and the provider could be built; stop before
		// touching the vendor API.
		sdk.Infof("dns01: dry run for %s on %s", req.Provider, req.Domain)
		return nil
	}

	if present {
		sdk.Infof("dns01: presenting %s via %s", req.EffectiveFQDN, req.Provider)
		if err := p.Present(ctx, req.Domain, req.Token, req.KeyAuth); err != nil {
			return sdk.Internal(secrets.message(req.Provider, "publishing the record", err))
		}
		h.keepPresented(key, p)
		return nil
	}

	sdk.Infof("dns01: cleaning up %s via %s", req.EffectiveFQDN, req.Provider)
	if err := p.CleanUp(ctx, req.Domain, req.Token, req.KeyAuth); err != nil {
		return sdk.Internal(secrets.message(req.Provider, "removing the record", err))
	}
	return nil
}

// useRecursiveNameservers makes lego's default DNS client query the given
// recursive nameservers and returns the function that puts the previous client
// back. lego's providers find the zone, and follow the challenge record's
// CNAME, through that client in Present and CleanUp; without this they ask the
// system resolvers, which with split-horizon DNS answer for an internal zone
// the DNS vendor does not know (nginxui/plugin-dns01#4). NGINX UI 2.x swapped
// the client the same way around every certificate it issued.
//
// With no nameservers the default client, which reads the system resolvers, is
// left alone. lego adds port 53 to an entry without a port.
//
// The client is process wide, so the caller must hold envMu until it has
// restored the previous client.
func useRecursiveNameservers(nameservers []string) (restore func()) {
	if len(nameservers) == 0 {
		return func() {}
	}

	opts := dns01.NewOptions()
	opts.RecursiveNameservers = slices.Clone(nameservers)

	previous := dns01.DefaultClient()
	dns01.SetDefaultClient(dns01.NewClient(opts))
	return func() { dns01.SetDefaultClient(previous) }
}

// newPresentedKey identifies the record of a request. The fingerprint covers
// the credentials and the options, so a cleanup sent with other credentials
// never reuses the provider built from these.
func newPresentedKey(req sdk.DNS01Request) presentedKey {
	hash := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(req.Config)) {
		fmt.Fprintf(hash, "c%d:%s=%d:%s\n", len(k), k, len(req.Config[k]), req.Config[k])
	}
	for _, k := range slices.Sorted(maps.Keys(req.Options)) {
		v := fmt.Sprint(req.Options[k])
		fmt.Fprintf(hash, "o%d:%s=%d:%s\n", len(k), k, len(v), v)
	}
	return presentedKey{
		provider:    req.Provider,
		fingerprint: hex.EncodeToString(hash.Sum(nil)),
		domain:      req.Domain,
		token:       req.Token,
		keyAuth:     req.KeyAuth,
	}
}

// keepPresented remembers the provider that published a record, dropping the
// entries whose cleanup never came.
func (h *Handler) keepPresented(key presentedKey, p challenge.Provider) {
	h.presentedMu.Lock()
	defer h.presentedMu.Unlock()

	now := time.Now()
	if h.presented == nil {
		h.presented = make(map[presentedKey]presentedEntry)
	}
	maps.DeleteFunc(h.presented, func(_ presentedKey, e presentedEntry) bool {
		return now.After(e.expires)
	})
	h.presented[key] = presentedEntry{provider: p, expires: now.Add(presentedTTL)}
}

// takePresented returns and forgets the provider that published a record, or
// nil when there is none.
func (h *Handler) takePresented(key presentedKey) challenge.Provider {
	h.presentedMu.Lock()
	defer h.presentedMu.Unlock()

	entry, ok := h.presented[key]
	if !ok {
		return nil
	}
	delete(h.presented, key)
	if time.Now().After(entry.expires) {
		return nil
	}
	return entry.provider
}

// Options reports the propagation timings lego would use for the provider.
func (h *Handler) Options(ctx context.Context, params protocol.DNS01OptionsParams) (protocol.DNS01OptionsResult, error) {
	cfg, ok := catalog.Get(params.Provider)
	if !ok {
		return protocol.DNS01OptionsResult{}, sdk.InvalidConfig("provider", "unknown DNS provider: "+params.Provider)
	}

	envMu.Lock()
	defer envMu.Unlock()

	scope := newEnvScope(cfg)
	defer scope.CleanEnv()

	if err := scope.SetEnv(params.Config); err != nil {
		return protocol.DNS01OptionsResult{}, sdk.Internal("could not export the provider configuration: " + err.Error())
	}

	secrets := exportedCredentials(cfg)
	defer redactLogs(cfg.Code, secrets)()

	p, err := dnsproviders.NewDNSChallengeProviderByName(params.Provider)
	if err != nil {
		return protocol.DNS01OptionsResult{}, configError(cfg, params.Config, secrets, err)
	}

	timeout, interval := h.defaultTimings(ctx)
	if pt, ok := p.(challenge.ProviderTimeout); ok {
		timeout, interval = pt.Timeout()
	}

	var sequential time.Duration
	if sp, ok := p.(sequentialProvider); ok {
		sequential = sp.Sequential()
	}

	return protocol.DNS01OptionsResult{
		PropagationTimeoutSeconds: int(timeout.Seconds()),
		PollingIntervalSeconds:    int(interval.Seconds()),
		SequentialIntervalSeconds: int(sequential.Seconds()),
	}, nil
}

// defaultTimings returns lego's defaults, with the propagation timeout
// overridden by the plugin setting when the user configured one.
func (h *Handler) defaultTimings(ctx context.Context) (timeout, interval time.Duration) {
	timeout, interval = dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
	if d := h.settingsFor(ctx).DefaultPropagationTimeout; d > 0 {
		timeout = d
	}
	return timeout, interval
}

// Validate instantiates the provider to confirm the credentials are complete.
// It never contacts the vendor API.
func (h *Handler) Validate(_ context.Context, providerCode string, config map[string]string) error {
	cfg, ok := catalog.Get(providerCode)
	if !ok {
		return sdk.InvalidConfig("provider", "unknown DNS provider: "+providerCode)
	}

	envMu.Lock()
	defer envMu.Unlock()

	scope := newEnvScope(cfg)
	defer scope.CleanEnv()

	if err := scope.SetEnv(config); err != nil {
		return sdk.Internal("could not export the provider configuration: " + err.Error())
	}

	secrets := exportedCredentials(cfg)
	defer redactLogs(cfg.Code, secrets)()

	if _, err := dnsproviders.NewDNSChallengeProviderByName(providerCode); err != nil {
		return configError(cfg, config, secrets, err)
	}
	return nil
}

// optionCheckRecursiveNSPropagation turns the recursive resolver check on for
// a certificate. It replaces disable_recursive_ns_propagation, whose false
// value the challenge form of 1.0.0 wrote for every certificate it saved.
const optionCheckRecursiveNSPropagation = "check_recursive_ns_propagation"

// Check runs the DNS propagation check for one challenge record.
//
// With both nameserver checks off nothing is left to query. The plugin then
// reports dns01.check as unsupported, and NGINX UI waits a fixed time before
// asking for validation, as the challenge form describes.
func (h *Handler) Check(ctx context.Context, params protocol.DNS01CheckParams) (protocol.DNS01CheckResult, error) {
	opts := checkOptions(params, h.settingsFor(ctx))
	if opts.DisableAuthoritativeNSPropagation && opts.DisableRecursiveNSPropagation {
		return protocol.DNS01CheckResult{}, sdk.Unsupported(protocol.MethodDNS01Check)
	}
	return check.Propagated(ctx, opts)
}

// checkOptions maps a check request onto the checker options.
//
// The recursive check only runs when the certificate turned it on with
// check_recursive_ns_propagation. Before the providers moved into this plugin,
// NGINX UI only waited for the authoritative nameservers, because local
// resolvers such as systemd-resolved at 127.0.0.53 often do not return a fresh
// TXT record in time (0xJacky/nginx-ui#1711, #1719). The older
// disable_recursive_ns_propagation option can only keep the check off.
func checkOptions(params protocol.DNS01CheckParams, settings Settings) check.Options {
	return check.Options{
		FQDN:                              params.FQDN,
		Value:                             params.Value,
		RecursiveNameservers:              settings.RecursiveNameservers,
		DisableCNAME:                      boolOption(params.Options, protocol.DNS01OptionDisableCNAME),
		DisableAuthoritativeNSPropagation: boolOption(params.Options, protocol.DNS01OptionDisableAuthoritativeNSPropagation),
		DisableRecursiveNSPropagation:     !boolOption(params.Options, optionCheckRecursiveNSPropagation),
	}
}

// applyCNAMEOption exports LEGO_DISABLE_CNAME_SUPPORT for the duration of the
// call when the certificate asked for it.
func applyCNAMEOption(scope *envScope, options map[string]any) error {
	if !boolOption(options, protocol.DNS01OptionDisableCNAME) {
		return nil
	}
	if err := scope.SetRaw(envDisableCNAME, "true"); err != nil {
		return fmt.Errorf("could not set %s: %w", envDisableCNAME, err)
	}
	return nil
}

// boolOption reads a per-certificate option that may arrive as a bool or a string.
func boolOption(options map[string]any, key string) bool {
	v, ok := options[key]
	if !ok {
		return false
	}

	switch value := v.(type) {
	case bool:
		return value
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(value))
		return err == nil && parsed
	case float64:
		return value != 0
	default:
		return false
	}
}

// missingCredentialsPrefix is the message lego's env helper produces when a
// required variable is empty.
const missingCredentialsPrefix = "some credentials information are missing:"

// configError maps a provider constructor failure onto an invalid config error
// naming the offending field when it can be identified. The message holds no
// credential.
func configError(cfg catalog.Config, config map[string]string, secrets credentials, err error) error {
	field := missingField(cfg, config, err)
	if field == "" {
		// The provider quotes the value it cannot read, which the message
		// leaves out, so name its field instead.
		field = secrets.fieldIn(err.Error())
	}
	return sdk.InvalidConfig(field, secrets.message(cfg.Code, "reading the configuration", err))
}

func missingField(cfg catalog.Config, config map[string]string, err error) string {
	msg := err.Error()

	if idx := strings.Index(msg, missingCredentialsPrefix); idx >= 0 {
		rest := strings.TrimSpace(msg[idx+len(missingCredentialsPrefix):])
		// lego joins the names with a comma and may append its own context.
		rest = strings.SplitN(rest, ":", 2)[0]
		for _, name := range strings.FieldsFunc(strings.ReplaceAll(rest, " or ", ","), func(r rune) bool { return r == ',' }) {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				// The form lists canonical keys only, so name that one.
				return cfg.CanonicalKey(trimmed)
			}
		}
	}

	// Fall back to the first required credential of the form left empty,
	// skipping the ones that belong to a sign-in method.
	if form := cfg.Form(); form != nil {
		inMethod := make(map[string]bool)
		for _, m := range form.Methods {
			for _, key := range m.Fields {
				inMethod[key] = true
			}
		}
		fields := make(map[string]protocol.DNS01ProviderField, len(form.Fields))
		for _, f := range form.Fields {
			fields[f.Key] = f
			if f.Group == protocol.DNS01FieldGroupCredential && !f.Optional && !inMethod[f.Key] && strings.TrimSpace(config[f.Key]) == "" {
				return f.Key
			}
		}
		if m, ok := chosenMethod(form.Methods, config); ok {
			for _, key := range m.Fields {
				if !fields[key].Optional && strings.TrimSpace(config[key]) == "" {
					return key
				}
			}
		}
	}
	return ""
}

// chosenMethod guesses the sign-in method a config was saved for: the first
// one with a value in its fields, otherwise the recommended one, then the
// first one.
func chosenMethod(methods []protocol.DNS01ProviderMethod, config map[string]string) (protocol.DNS01ProviderMethod, bool) {
	if len(methods) == 0 {
		return protocol.DNS01ProviderMethod{}, false
	}
	for _, m := range methods {
		for _, key := range m.Fields {
			if strings.TrimSpace(config[key]) != "" {
				return m, true
			}
		}
	}
	for _, m := range methods {
		if m.Recommended {
			return m, true
		}
	}
	return methods[0], true
}
