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
	"syscall"
	"unicode"
	"unicode/utf16"

	legolog "github.com/go-acme/lego/v5/log"

	"github.com/nginxui/plugin-dns01/catalog"
)

const (
	// redacted stands in for a credential.
	redacted = "***"
	// minCut is the shortest credential that is cut out of a text. A shorter
	// one is a part of ordinary words, and cutting it out would tell where it
	// is, so such a text is dropped as a whole.
	minCut = 4
	// minPart is the length from which a part of a credential counts as one,
	// see isKeyLike.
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
	reHexEscape   = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}`)
	reBackslash   = regexp.MustCompile(`\\([^A-Za-z0-9])`)
	reDomain      = regexp.MustCompile(`^[A-Za-z0-9_*-]+(?:\.[A-Za-z0-9_-]+)+\.?$`)
	reSecretName  = regexp.MustCompile(`(?i)key|secret|token|password|passphrase`)
	reStatusCode  = regexp.MustCompile(`(?i)\bstatus(?:[ _]?code)?["':=\s\[]*([1-5][0-9]{2})\b`)
	urlTrailChars = `.,:;)]}`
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
		case field.Secret:
			texts = append([]string{value}, credentialParts(value)...)
		case strings.Contains(value, "://"):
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

// credentialParts returns the parts of a secret value a message can repeat on
// their own: the passwords of a "domain:password" list, the lines of a private
// key, the secrets of a JSON document and the halves of a "prefix.secret" key.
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
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil &&
		(strings.HasPrefix(string(decoded), "{") || strings.HasPrefix(string(decoded), "-----BEGIN")) {
		return credentialParts(string(decoded))
	}

	var parts []string
	items := strings.Split(value, ",")
	isDomainList := slices.ContainsFunc(items, func(item string) bool {
		name, _, ok := strings.Cut(item, ":")
		return ok && reDomain.MatchString(strings.TrimSpace(name))
	})
	for _, item := range items {
		if isDomainList {
			// Whatever is not a domain is a password, or a half of one with
			// a comma in it.
			if name, password, ok := strings.Cut(item, ":"); ok && reDomain.MatchString(strings.TrimSpace(name)) {
				item = password
			}
			parts = append(parts, item)
		}
		for _, part := range strings.FieldsFunc(item, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(":;|.", r) }) {
			if isKeyLike(part) {
				parts = append(parts, part)
			}
		}
	}
	return parts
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
	for line := range strings.FieldsFuncSeq(strings.ReplaceAll(key, `\n`, "\n"), func(r rune) bool { return r == '\n' || r == '\r' }) {
		if line = strings.TrimSpace(line); len(line) >= minKeyLine && !strings.HasPrefix(line, "-----") {
			lines = append(lines, line)
		}
	}
	return lines
}

// isKeyLike tells a part that can be a key from a word.
func isKeyLike(part string) bool {
	return len(part) >= minPart || len(part) >= minCut && strings.ContainsFunc(part, unicode.IsDigit)
}

// addressCredentials returns the login and the query values inside an address.
func addressCredentials(address string) []string {
	_, rest, _ := strings.Cut(address, "://")
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}

	var found []string
	login := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		login = authority[:at]
	} else if _, err := url.Parse(address); err != nil {
		// A password with a "/" or "#" that is not encoded. The error of the
		// parser repeats the pieces of it.
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			login = rest[:at]
			_, password, _ := strings.Cut(login, ":")
			found = append(found, strings.FieldsFunc(password, func(r rune) bool { return strings.ContainsRune("/?#:", r) })...)
		}
	}
	if name, password, ok := strings.Cut(login, ":"); ok {
		found = append(found, password, unescapePercent(password))
	} else if isKeyLike(name) {
		// A token can stand alone in front of the "@".
		found = append(found, name, unescapePercent(name))
	}

	if parsed, err := url.Parse(address); err == nil {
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
	if text, ok := c.redact(err.Error()); ok {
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
			spans = appendSpans(spans, lower, lowerASCII(form))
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
	}
	if encoded, err := json.Marshal(secret); err == nil {
		forms = append(forms, string(encoded[1:len(encoded)-1]))
	}
	return forms
}

// span is a part of a text to cut out.
type span struct{ start, end int }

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
			v.texts = append(v.texts, text)
		}
	}
}

func (v textViews) contain(secret string) bool {
	lower := strings.ToLower(secret)
	holds := func(view string) bool { return strings.Contains(view, lower) }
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

// redactLogs keeps the credentials out of what lego and the clients of the
// vendors log, and returns the function that puts the loggers back. They are
// process wide, so the caller must hold envMu until then.
func redactLogs(c credentials) (restore func()) {
	previousLego, previousStd := legolog.Default(), stdlog.Writer()
	legolog.SetDefault(slog.New(slog.NewTextHandler(redactingWriter{os.Stdout, c}, nil)))
	stdlog.SetOutput(redactingWriter{previousStd, c})
	return func() {
		legolog.SetDefault(previousLego)
		stdlog.SetOutput(previousStd)
	}
}

// redactingWriter writes log lines, one per call, without the credentials.
type redactingWriter struct {
	w io.Writer
	c credentials
}

func (r redactingWriter) Write(line []byte) (int, error) {
	text, ok := r.c.redact(string(line))
	if !ok {
		text = "a log line is left out because it may repeat a credential\n"
	}
	if _, err := io.WriteString(r.w, text); err != nil {
		return 0, fmt.Errorf("write log line: %w", err)
	}
	return len(line), nil
}
