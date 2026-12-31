package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf16"

	legolog "github.com/go-acme/lego/v5/log"
	"github.com/sirupsen/logrus"

	"github.com/nginxui/plugin-dns01/catalog"
)

const (
	// redacted stands in for a credential.
	redacted = "***"
	// minCut is the shortest credential that is cut out of a text. A shorter
	// one is a part of ordinary words, and cutting it out would tell where it
	// is, so such a text is dropped as a whole.
	minCut = 4
	// minPart is the length from which a part of a credential counts as one.
	// Shorter ones are words and numbers of ordinary texts. A credential below
	// it is only cut out where it stands as a word of its own.
	minPart = 8
	// minKeyLine is the length from which a line of a private key counts.
	minKeyLine = 16
	// maxText is the size of a text that is still searched for credentials.
	maxText = 256 << 10
)

var (
	reURL         = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>\\]+`)
	reBase64      = regexp.MustCompile(`[A-Za-z0-9+/_-]{6,}`)
	rePercent     = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reUnicode     = regexp.MustCompile(`(?:\\[uU][0-9A-Fa-f]{4})+`)
	reLongUnicode = regexp.MustCompile(`\\U00[0-9A-Fa-f]{6}`)
	reHexEscape   = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}`)
	reBackslash   = regexp.MustCompile(`\\([^A-Za-z0-9])`)
	reScheme      = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9+.-]*://|https?:/*)`)
	reSecretName  = regexp.MustCompile(`(?i)key|secret|token|password|passphrase`)
	reStatusCode  = regexp.MustCompile(`(?i)\bstatus(?:[ _]?code)?["':=\s\[]*([1-5][0-9]{2})\b`)
	urlTrailChars = `.,:;)]}`

	// programOutputs match the places where an error quotes the output of a
	// program that a cloud's client ran to sign in. The groups stay.
	programOutputs = []*regexp.Regexp{
		// The credential_process of an AWS profile.
		regexp.MustCompile(`(?s)(parse failed of process output: ).*(, error: )`),
		// The executable of a Google external account.
		regexp.MustCompile(`(?s)(unable to parse "(?:response|output file)": ).*()$`),
		regexp.MustCompile(`(?s)(externalaccount: unable to parse (?:response|output file)\nResponse: ).*()$`),
		regexp.MustCompile(`(?s)(contains unsuccessful response: ).*()$`),
	}
	// reAzureTool starts what a command line tool of Azure printed.
	reAzureTool = regexp.MustCompile(`(?:AzureCLI|AzureDeveloperCLI|AzurePowerShell)Credential: `)
	// reNextEntry starts the next entry in a list of sign-in methods.
	reNextEntry = regexp.MustCompile(`\n\t[^\t]`)
	// reAzureHelp is what the client adds at the very end.
	reAzureHelp = regexp.MustCompile(`\.? To troubleshoot, visit https://aka\.ms/azsdk/go/identity/troubleshoot#(?:azure-cli|azd|azure-pwsh)$`)
	// reAzureState matches what the client says itself instead of an output.
	reAzureState = regexp.MustCompile(`^(?:exit status \d+|signal: [a-z ]+|executable not found on path)$`)

	// pairFields are the fields lego reads as a "name:password" list.
	pairFields = []string{"DNSHOMEDE_CREDENTIALS", "HURRICANE_TOKENS", "MYADDR_PRIVATE_KEYS_MAPPING", "SYSE_CREDENTIALS"}
)

// credential is one text no message may repeat and the form field it is from.
type credential struct {
	field string
	text  string
}

// credentials are the credentials of the configuration a call runs with.
type credentials []credential

// exportedCredentials collects the credentials of a provider from the process
// environment, which is where lego reads them: every secret field, and the
// login inside an address. The caller holds envMu and has exported the
// configuration.
func exportedCredentials(cfg catalog.Config) credentials {
	form := cfg.Form()
	if form == nil {
		return nil
	}
	var found credentials
	for _, field := range form.Fields {
		value := strings.TrimSpace(os.Getenv(field.Key))
		var texts []string
		switch {
		case value == "":
			continue
		case slices.Contains(pairFields, field.Key):
			texts = append([]string{value}, pairCredentials(value)...)
		case field.Secret:
			texts = append([]string{value}, credentialParts(value)...)
		default:
			texts = addressCredentials(value)
		}
		for _, text := range texts {
			if text = strings.TrimSpace(text); text != "" {
				found = append(found, credential{field: field.Key, text: text})
			}
		}
	}
	return found
}

// pairCredentials returns the passwords of a "name:password" list. An item
// that is no pair is one as a whole, because the provider quotes it.
func pairCredentials(value string) []string {
	var found []string
	for item := range strings.SplitSeq(value, ",") {
		if _, password, ok := strings.Cut(item, ":"); ok {
			item = password
		}
		found = append(found, item)
	}
	return found
}

// credentialParts returns the parts of a secret value a message can repeat on
// their own: the lines of a private key, the secrets of a JSON document and the
// halves of a "prefix.secret" key.
func credentialParts(value string) []string {
	var document any
	if json.Unmarshal([]byte(value), &document) == nil {
		if _, isObject := document.(map[string]any); isObject {
			return documentSecrets(document, "")
		}
	}
	if strings.Contains(value, "-----BEGIN") {
		return keyLines(value)
	}
	compact := strings.Join(strings.Fields(strings.NewReplacer("-", "+", "_", "/", "=", "").Replace(value)), "")
	if decoded, err := base64.RawStdEncoding.DecodeString(compact); err == nil &&
		(strings.HasPrefix(string(decoded), "{") || strings.HasPrefix(string(decoded), "-----BEGIN")) {
		return credentialParts(string(decoded))
	}

	return slices.DeleteFunc(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",:;|.", r)
	}), func(part string) bool { return !isKeyLike(part) })
}

// documentSecrets returns the values of a JSON document whose name says that
// they are secret.
func documentSecrets(node any, name string) []string {
	var found []string
	switch node := node.(type) {
	case string:
		if reSecretName.MatchString(name) {
			found = append(append(found, node), keyLines(node)...)
		}
	case []any:
		for _, child := range node {
			found = append(found, documentSecrets(child, name)...)
		}
	case map[string]any:
		for key, child := range node {
			// "token_uri" names an address.
			if !strings.HasSuffix(key, "_uri") && !strings.HasSuffix(key, "_url") {
				found = append(found, documentSecrets(child, key)...)
			}
		}
	}
	return found
}

// keyLines returns the lines of a private key.
func keyLines(key string) []string {
	var lines []string
	for line := range strings.FieldsFuncSeq(strings.NewReplacer(`\n`, "\n", `\r`, "\r").Replace(key), func(r rune) bool { return r == '\n' || r == '\r' }) {
		if line = strings.TrimSpace(line); len(line) >= minKeyLine && !strings.HasPrefix(line, "-----") {
			lines = append(lines, line)
		}
	}
	return lines
}

// isKeyLike tells a part that can be a key from the words of a passphrase, which
// are in ordinary messages too.
func isKeyLike(part string) bool {
	return len(part) >= minPart && strings.ContainsFunc(part, unicode.IsDigit)
}

// addressCredentials returns the login and the query values inside an address,
// also when its scheme is missing or misspelled. Any other value has none.
func addressCredentials(address string) []string {
	rest := address[len(reScheme.FindString(address)):]
	hasScheme := strings.Contains(address, "://")
	parsed, err := url.Parse(address)

	var found []string
	at := strings.LastIndex(rest, "@")
	login := rest[:max(at, 0)]
	name, password, _ := strings.Cut(login, ":")
	isEncoded := !strings.ContainsAny(login, "/?#")
	switch {
	case password != "":
		found = append(found, password, unescapePercent(password))
		if !isEncoded {
			// A "/", "?" or "#" in the password ends the host for the parser,
			// so messages repeat the pieces of it.
			for piece := range strings.FieldsFuncSeq(password, func(r rune) bool { return strings.ContainsRune("/?#:@", r) }) {
				if err != nil || len(piece) >= minCut {
					found = append(found, piece)
				}
			}
		}
	case strings.HasSuffix(login, ":"), len(name) >= minPart && hasScheme && !strings.Contains(name, "?"):
		// A token can stand alone in front of the "@".
		found = append(found, name, unescapePercent(name))
	}

	if err == nil {
		for _, values := range parsed.Query() {
			found = append(found, slices.DeleteFunc(values, func(v string) bool { return !isKeyLike(v) })...)
		}
	}
	return found
}

// message returns the text of an error without the credentials. An error that
// repeats one in a way that cannot be cut out is described by operation,
// reason, status code and host instead.
func (c credentials) message(provider, operation string, err error) string {
	if text, ok := c.redact(dropProgramOutput(err.Error())); ok {
		return text
	}

	var details []string
	if reason := failureReason(err); reason != "" {
		details = append(details, reason)
	}
	if m := reStatusCode.FindStringSubmatch(err.Error()); m != nil && !c.in(m[1]) {
		details = append(details, "status code "+m[1])
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil && parsed.Host != "" && !c.in(parsed.Host) {
			details = append(details, "host "+parsed.Host)
		}
	}
	text := provider + ": " + operation + " failed"
	if len(details) > 0 {
		text += " (" + strings.Join(details, ", ") + ")"
	}
	return text + "; the full message is left out because it may repeat a credential"
}

// failureReason names the usual reasons of a failed request in fixed words.
func failureReason(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "no such host"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return ""
	}
}

// fieldIn returns the form field whose credential a text repeats.
func (c credentials) fieldIn(text string) string {
	views := viewsOf(text)
	for _, cred := range c {
		// A short value is in many texts by chance.
		if len(cred.text) >= minCut && views.contain(cred.text) {
			return cred.field
		}
	}
	return ""
}

// redact cuts the credentials out of a text, along with the login and the query
// of every URL. It reports false when one is left that cannot be cut out, and for
// a text too long to search.
func (c credentials) redact(text string) (string, bool) {
	if len(text) > maxText {
		return "", false
	}
	// All of them are looked up in the original text: one can be a part of
	// another, and the rest would not be recognized.
	lower := lowerASCII(text)
	var spans []span
	for _, cred := range c {
		if len(cred.text) < minCut {
			continue
		}
		for _, form := range writtenForms(cred.text) {
			found := appendSpans(nil, lower, lowerASCII(form))
			if len(cred.text) < minPart && slices.ContainsFunc(found, func(s span) bool { return s.insideWord(text) }) {
				// "***dns" would tell what is missing.
				return "", false
			}
			spans = append(spans, found...)
		}
	}
	for _, at := range reBase64.FindAllStringIndex(text, -1) {
		// Basic authentication encodes the password with the user name.
		var word textViews
		word.addBase64(text[at[0]:at[1]])
		if slices.ContainsFunc(c, func(cred credential) bool { return word.contain(cred.text) }) {
			spans = append(spans, span{at[0], at[1]})
		}
	}

	text = reURL.ReplaceAllStringFunc(replaceSpans(text, spans), shortenURL)
	return text, !c.in(text)
}

// dropProgramOutput cuts the output of a program out of an error. It can hold
// secrets that are not in the configuration.
func dropProgramOutput(text string) string {
	const left = "(program output left out)"
	for _, re := range programOutputs {
		text = re.ReplaceAllString(text, "${1}"+left+"${2}")
	}

	at := reAzureTool.FindStringIndex(text)
	if at == nil {
		return text
	}
	// The client indents the lines of an entry by two tabs when it lists what it
	// tried, so there one tab starts the next entry. Without a list it passes the
	// output on as it is, and nothing in it can be trusted to be the end. The
	// heading only counts in front of the first output, which could imitate it.
	isList := strings.Contains(text[:at[0]], "\nAttempted credentials:\n\t")
	var out strings.Builder
	for ; at != nil; at = reAzureTool.FindStringIndex(text) {
		out.WriteString(text[:at[1]])
		text = text[at[1]:]
		end := len(text)
		if next := reNextEntry.FindStringIndex(text); isList && next != nil {
			end = next[0]
		}
		output := text[:end]
		help := reAzureHelp.FindString(output)
		if output = strings.TrimSuffix(output, help); !reAzureState.MatchString(output) {
			output = left
		}
		out.WriteString(output + help)
		text = text[end:]
	}
	return out.String() + text
}

// in reports whether a text holds a credential in any encoding.
func (c credentials) in(text string) bool {
	views := viewsOf(text)
	return slices.ContainsFunc(c, func(cred credential) bool { return views.contain(cred.text) })
}

// shortenURL drops the login and the query of a URL. Services take keys,
// session tokens and signatures there.
func shortenURL(match string) string {
	address := strings.TrimRight(match, urlTrailChars)
	trail := match[len(address):]
	if i := strings.IndexAny(address, "?#"); i >= 0 {
		address = address[:i+1] + redacted
	}
	scheme, rest, _ := strings.Cut(address, "://")
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = redacted + authority[i:]
	}
	return scheme + "://" + authority + path + trail
}

// writtenForms returns the ways a message can write a credential.
func writtenForms(secret string) []string {
	quoted := strconv.Quote(secret)
	forms := []string{
		secret,
		quoted[1 : len(quoted)-1],
		url.QueryEscape(secret),
		url.PathEscape(secret),
		url.UserPassword("", secret).String()[1:],
		html.EscapeString(secret),
		// The way a "+" reads that was not encoded in a query.
		strings.ReplaceAll(secret, "+", " "),
	}
	if encoded, err := json.Marshal(secret); err == nil {
		forms = append(forms, string(encoded[1:len(encoded)-1]))
	}
	return forms
}

// span is a part of a text to cut out.
type span struct{ start, end int }

// insideWord reports whether a letter or digit stands right beside the span.
func (s span) insideWord(text string) bool {
	isWord := func(b byte) bool { return '0' <= b && b <= '9' || 'a' <= b|0x20 && b|0x20 <= 'z' }
	return s.start > 0 && isWord(text[s.start-1]) || s.end < len(text) && isWord(text[s.end])
}

func appendSpans(spans []span, text, form string) []span {
	for from := 0; form != ""; {
		i := strings.Index(text[from:], form)
		if i < 0 {
			break
		}
		spans = append(spans, span{from + i, from + i + len(form)})
		// The next one can overlap this one.
		from += i + 1
	}
	return spans
}

// replaceSpans replaces parts of a text, and parts that overlap as one.
func replaceSpans(text string, spans []span) string {
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	var out strings.Builder
	position := 0
	for i := 0; i < len(spans); {
		merged := spans[i]
		for i++; i < len(spans) && spans[i].start < merged.end; i++ {
			merged.end = max(merged.end, spans[i].end)
		}
		out.WriteString(text[position:merged.start])
		out.WriteString(redacted)
		position = merged.end
	}
	out.WriteString(text[position:])
	return out.String()
}

// textViews holds, in lower case, the ways a text can be read.
type textViews struct {
	texts []string
	// binary holds decoded words that are no readable text. Most of them were
	// no base64, and a short credential is among their bytes by chance.
	binary []string
}

// viewsOf reads a text as it is and with its escapes decoded, however often it
// was escaped.
func viewsOf(text string) textViews {
	// The placeholder is no credential.
	text = strings.ReplaceAll(text, redacted, "\x00")
	var views textViews
	for range 4 {
		views.texts = append(views.texts, strings.ToLower(text))
		if strings.Contains(text, "+") {
			views.texts = append(views.texts, strings.ToLower(strings.ReplaceAll(text, "+", " ")))
		}
		for _, word := range reBase64.FindAllString(text, -1) {
			views.addBase64(word)
		}
		next := html.UnescapeString(unescapePercent(unescapeBackslash(text)))
		if next == text {
			break
		}
		text = next
	}
	return views
}

// addBase64 adds what a word reads as when it is base64. Another letter or a
// path can stand right in front of the encoded text, so every alignment is
// tried.
func (v *textViews) addBase64(word string) {
	word = strings.NewReplacer("-", "+", "_", "/").Replace(word)
	for start := range 4 {
		aligned := word[start:]
		// One letter alone is no group.
		if len(aligned)%4 == 1 {
			aligned = aligned[:len(aligned)-1]
		}
		decoded, err := base64.RawStdEncoding.DecodeString(aligned)
		if err != nil {
			continue
		}
		text := strings.ToLower(string(decoded))
		if strings.ContainsFunc(text, func(r rune) bool { return r == unicode.ReplacementChar || !unicode.IsPrint(r) }) {
			v.binary = append(v.binary, text)
		} else {
			// OAuth encodes the login before it goes into base64.
			v.texts = append(v.texts, text, strings.ToLower(unescapePercent(string(decoded))))
		}
	}
}

func (v textViews) contain(secret string) bool {
	lower, unescaped := strings.ToLower(secret), strings.ToLower(unescapePercent(secret))
	holds := func(view string) bool { return strings.Contains(view, lower) || strings.Contains(view, unescaped) }
	return slices.ContainsFunc(v.texts, holds) || len(secret) >= minCut && slices.ContainsFunc(v.binary, holds)
}

// lowerASCII lowers the ASCII letters only, which keeps every offset.
func lowerASCII(text string) string {
	lower := []byte(text)
	for i, b := range lower {
		if 'A' <= b && b <= 'Z' {
			lower[i] = b + 'a' - 'A'
		}
	}
	return string(lower)
}

func unescapePercent(text string) string {
	return rePercent.ReplaceAllStringFunc(text, func(escape string) string {
		value, _ := strconv.ParseUint(escape[1:], 16, 8)
		return string([]byte{byte(value)})
	})
}

func unescapeBackslash(text string) string {
	text = reHexEscape.ReplaceAllStringFunc(text, func(escape string) string {
		value, _ := strconv.ParseUint(escape[2:], 16, 8)
		return string([]byte{byte(value)})
	})
	text = reLongUnicode.ReplaceAllStringFunc(text, func(escape string) string {
		value, _ := strconv.ParseInt(escape[2:], 16, 32)
		return string(rune(value))
	})
	text = reUnicode.ReplaceAllStringFunc(text, func(escape string) string {
		// A character outside the basic plane is written as two escapes.
		var units []uint16
		for ; escape != ""; escape = escape[6:] {
			unit, _ := strconv.ParseUint(escape[2:6], 16, 16)
			units = append(units, uint16(unit))
		}
		return string(utf16.Decode(units))
	})
	return reBackslash.ReplaceAllString(text, "$1")
}

// nullFile takes what is dropped. It stays open, because a client can keep it.
var nullFile = sync.OnceValues(func() (*os.File, error) { return os.OpenFile(os.DevNull, os.O_WRONLY, 0) })

// redactLogs keeps the credentials out of what lego and the clients of the
// vendors log, and returns the function that puts the loggers back. stdout is the
// stream of the plugin protocol, which the SDK holds on its own, so lego's log
// goes to stderr, where the host reads log lines.
//
// What is printed past the loggers is dropped: an answer can repeat a request,
// and a program a provider runs can print secrets of its own.
//
// All of these are process wide, so the caller must hold envMu until then.
func redactLogs(provider string, c credentials) (restore func()) {
	previousLego, previousStd, previousLogrus := legolog.Default(), stdlog.Writer(), logrus.StandardLogger().Out
	previousStdout, previousStderr := os.Stdout, os.Stderr

	var lego slog.Handler = slog.NewTextHandler(redactingWriter{previousStderr, c}, nil)
	if provider == "exec" {
		lego = programOutputFilter{lego}
	}
	legolog.SetDefault(slog.New(lego))
	stdlog.SetOutput(redactingWriter{previousStd, c})
	// logrus holds stderr on its own.
	logrus.SetOutput(redactingWriter{previousLogrus, c})
	if null, err := nullFile(); err == nil {
		os.Stdout, os.Stderr = null, null
	}
	return func() {
		legolog.SetDefault(previousLego)
		stdlog.SetOutput(previousStd)
		logrus.SetOutput(previousLogrus)
		os.Stdout, os.Stderr = previousStdout, previousStderr
	}
}

// programOutputFilter drops the lines lego's exec provider logs. These are the
// output of the program, each as a message without attributes, unlike the lines
// of lego itself.
type programOutputFilter struct{ slog.Handler }

func (f programOutputFilter) Handle(ctx context.Context, record slog.Record) error {
	if record.NumAttrs() == 0 {
		return nil
	}
	return f.Handler.Handle(ctx, record)
}

// redactingWriter writes log lines, one per call, without the credentials.
type redactingWriter struct {
	w io.Writer
	c credentials
}

func (r redactingWriter) Write(line []byte) (int, error) {
	text, ok := r.c.redact(string(line))
	// The logger may have quoted the error.
	unquoted := strings.NewReplacer(`\"`, `"`, `\n`, "\n", `\t`, "\t").Replace(string(line))
	if !ok || dropProgramOutput(unquoted) != unquoted {
		text = "a log line is left out because it may hold a credential\n"
	}
	if _, err := io.WriteString(r.w, text); err != nil {
		return 0, fmt.Errorf("write log line: %w", err)
	}
	return len(line), nil
}
