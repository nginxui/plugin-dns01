package check_test

import (
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/nginxui/plugin-dns01/check"
)

const (
	// aaHint is what the detail says about an answer without the AA flag.
	aaHint = "answered without AA; a forwarding resolver may have intercepted the query"

	// nsName is a nameserver name only the fake recursive nameserver knows:
	// .invalid never resolves anywhere else (RFC 6761).
	nsName  = "ns1.nameservers.invalid."
	nsName2 = "ns2.nameservers.invalid."

	// shortTimeout is the query timeout of the tests that let a query time out.
	// They set ExtraTime as well, so that the retry and the lookups on the
	// recursive nameservers do not depend on how fast the machine is.
	shortTimeout = time.Second
)

// fakeZone is a DNS server that plays two parts. To a query that asks for
// recursion it is the recursive nameserver, which knows the zone, its
// nameservers and their addresses. To a query without recursion it is an
// authoritative nameserver of the zone, or whatever answers in its place.
type fakeZone struct {
	// value is the TXT value served for the challenge record. Empty serves
	// no record.
	value string
	// rcode is the response code of the authoritative answers.
	rcode int
	// aa is the AA flag of the authoritative answers.
	aa bool
	// drop is how many authoritative queries get no answer at all, counted
	// from the first one. Negative leaves every one unanswered.
	drop int
	// dropNth lists further authoritative queries that get no answer, the
	// first query being 1.
	dropNth []int

	// nsNames are the zone's nameservers. Empty means the IP literal
	// 127.0.0.1, which needs no lookup.
	nsNames []string
	// a and aaaa are the addresses every name in nsNames resolves to.
	a, aaaa []string

	mu            sync.Mutex
	authoritative int
	lookups       []string
}

func (z *fakeZone) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)

	if len(req.Question) == 0 {
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]

	if !req.RecursionDesired {
		z.mu.Lock()
		z.authoritative++
		n := z.authoritative
		z.mu.Unlock()

		if z.drop < 0 || n <= z.drop || slices.Contains(z.dropNth, n) {
			return
		}

		m.Authoritative = z.aa
		m.Rcode = z.rcode
		if z.rcode == dns.RcodeSuccess && z.value != "" && q.Name == challenge && q.Qtype == dns.TypeTXT {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: challenge, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{z.value},
			})
		}
		_ = w.WriteMsg(m)
		return
	}

	m.RecursionAvailable = true

	names := z.nsNames
	if len(names) == 0 {
		names = []string{"127.0.0.1."}
	}

	switch {
	case q.Name == zone && q.Qtype == dns.TypeSOA:
		m.Answer = append(m.Answer, soa())

	case q.Name == zone && q.Qtype == dns.TypeNS:
		for _, name := range names {
			m.Answer = append(m.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  name,
			})
		}

	case slices.Contains(names, q.Name) && q.Qtype == dns.TypeA:
		z.recordLookup("A " + q.Name)
		for _, ip := range z.a {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			})
		}

	case slices.Contains(names, q.Name) && q.Qtype == dns.TypeAAAA:
		z.recordLookup("AAAA " + q.Name)
		for _, ip := range z.aaaa {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP(ip),
			})
		}
	}

	_ = w.WriteMsg(m)
}

func (z *fakeZone) recordLookup(lookup string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.lookups = append(z.lookups, lookup)
}

// authoritativeQueries is the number of queries received without recursion.
func (z *fakeZone) authoritativeQueries() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.authoritative
}

func (z *fakeZone) seenLookups() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return slices.Clone(z.lookups)
}

// requireIPv6Loopback skips the test on a machine without ::1.
func requireIPv6Loopback(t *testing.T) {
	t.Helper()

	probe, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback address: %v", err)
	}
	_ = probe.Close()
}

// startIPv6OnlyServer serves handler on a port of ::1 that nothing uses on
// 127.0.0.1, and returns the port.
func startIPv6OnlyServer(t *testing.T, handler dns.Handler) string {
	t.Helper()
	requireIPv6Loopback(t)

	for range 20 {
		pc, ln, port, err := listen("::1", "0")
		if err != nil {
			t.Fatalf("listen on ::1: %v", err)
		}
		probe, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			// Something has the port on 127.0.0.1: try another one.
			_ = pc.Close()
			_ = ln.Close()
			continue
		}
		_ = probe.Close()

		serve(t, pc, ln, handler)
		return port
	}

	t.Fatal("found no port of ::1 that is unused on 127.0.0.1")
	return ""
}

// startIPv4OnlyServer serves handler on a port of 127.0.0.1 that nothing uses
// on ::1, and returns the port.
func startIPv4OnlyServer(t *testing.T, handler dns.Handler) string {
	t.Helper()
	requireIPv6Loopback(t)

	for range 20 {
		pc, ln, port, err := listen("127.0.0.1", "0")
		if err != nil {
			t.Fatalf("listen on 127.0.0.1: %v", err)
		}
		probe, err := net.ListenPacket("udp", net.JoinHostPort("::1", port))
		if err != nil {
			// Something has the port on ::1: try another one.
			_ = pc.Close()
			_ = ln.Close()
			continue
		}
		_ = probe.Close()

		serve(t, pc, ln, handler)
		return port
	}

	t.Fatal("found no port of 127.0.0.1 that is unused on ::1")
	return ""
}

// startDualStackServers serves v4 on 127.0.0.1 and v6 on ::1, both on the same
// port, and returns "127.0.0.1:<port>".
func startDualStackServers(t *testing.T, v4, v6 dns.Handler) string {
	t.Helper()
	requireIPv6Loopback(t)

	for range 20 {
		pc4, ln4, port, err := listen("127.0.0.1", "0")
		if err != nil {
			t.Fatalf("listen on 127.0.0.1: %v", err)
		}
		pc6, ln6, _, err := listen("::1", port)
		if err != nil {
			// The port is taken on ::1: try another one.
			_ = pc4.Close()
			_ = ln4.Close()
			continue
		}

		serve(t, pc4, ln4, v4)
		serve(t, pc6, ln6, v6)
		return net.JoinHostPort("127.0.0.1", port)
	}

	t.Fatal("found no port that is free on 127.0.0.1 and on ::1")
	return ""
}

// authoritativeOptions checks the authoritative nameservers only, which is
// what the plugin does unless a certificate turns the recursive check on.
func authoritativeOptions(addr string) check.Options {
	opts := baseOptions(addr)
	opts.DisableRecursiveNSPropagation = true
	return opts
}

func propagated(t *testing.T, opts check.Options) (ready bool, detail string) {
	t.Helper()

	res, err := check.Propagated(t.Context(), opts)
	if err != nil {
		t.Fatalf("Propagated: %v", err)
	}
	return res.Ready, res.Detail
}

func TestAuthoritativeAnswerCarriesNoHint(t *testing.T) {
	addr := startServer(t, (&fakeZone{value: txtValue, aa: true}).ServeDNS)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if strings.Contains(detail, "without AA") {
		t.Fatalf("detail = %q, want no hint for an authoritative answer", detail)
	}
}

// A forwarding resolver that took over the query can still return the right
// record, so the missing flag is pointed out but does not fail the check.
func TestRightRecordWithoutAAPassesWithTheHint(t *testing.T) {
	addr := startServer(t, (&fakeZone{value: txtValue, aa: false}).ServeDNS)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if !strings.Contains(detail, addr+" "+aaHint) {
		t.Fatalf("detail = %q, want the hint naming %s", detail, addr)
	}
}

// The flag decides nothing in the other direction either: a wrong answer
// fails the check with or without it, and only the detail differs.
func TestFailedAnswerCarriesTheHintOnlyWithoutAA(t *testing.T) {
	cases := []struct {
		name   string
		zone   *fakeZone
		reason string
		hint   bool
	}{
		{
			name:   "another value without AA",
			zone:   &fakeZone{value: "some-other-value"},
			reason: "did not return the expected TXT record",
			hint:   true,
		},
		{
			name:   "no record without AA",
			zone:   &fakeZone{},
			reason: "did not return the expected TXT record",
			hint:   true,
		},
		{
			name:   "NXDOMAIN without AA",
			zone:   &fakeZone{rcode: dns.RcodeNameError},
			reason: "returned NXDOMAIN",
			hint:   true,
		},
		// A nameserver that refuses the query sets no flag, intercepted or not.
		{
			name:   "REFUSED without AA",
			zone:   &fakeZone{rcode: dns.RcodeRefused},
			reason: "returned REFUSED",
		},
		{
			name:   "another value with AA",
			zone:   &fakeZone{value: "some-other-value", aa: true},
			reason: "did not return the expected TXT record",
		},
		{
			name:   "NXDOMAIN with AA",
			zone:   &fakeZone{rcode: dns.RcodeNameError, aa: true},
			reason: "returned NXDOMAIN",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startServer(t, tc.zone.ServeDNS)

			ready, detail := propagated(t, authoritativeOptions(addr))
			if ready {
				t.Fatalf("Ready = true, detail = %q", detail)
			}
			if !strings.Contains(detail, tc.reason) {
				t.Fatalf("detail = %q, want it to keep the reason %q", detail, tc.reason)
			}
			if got := strings.Contains(detail, addr+" "+aaHint); got != tc.hint {
				t.Fatalf("detail = %q, hint present = %v, want %v", detail, got, tc.hint)
			}
		})
	}
}

// The recursive nameservers are not authoritative and never set the flag:
// their answers get no hint.
func TestRecursiveAnswerCarriesNoHint(t *testing.T) {
	// The handler of the older tests answers the TXT query whoever asks, with
	// the flag set. Here only the authoritative answers keep it.
	handler := zoneHandler(t, txtValue)
	addr := startServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.RecursionDesired {
			w = clearAA{w}
		}
		handler(w, req)
	})

	ready, detail := propagated(t, baseOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if strings.Contains(detail, "without AA") {
		t.Fatalf("detail = %q, want no hint for the recursive answers", detail)
	}
}

// clearAA removes the AA flag from the answers written through it.
type clearAA struct {
	dns.ResponseWriter
}

func (w clearAA) WriteMsg(m *dns.Msg) error {
	m.Authoritative = false
	return w.ResponseWriter.WriteMsg(m)
}

// The nameserver's name is resolved on the configured recursive nameserver,
// not on the system resolver, which cannot know a .invalid name.
func TestNameserverNameIsResolvedOnTheRecursiveNameservers(t *testing.T) {
	z := &fakeZone{value: txtValue, aa: true, nsNames: []string{nsName}, a: []string{"127.0.0.1"}}
	addr := startServer(t, z.ServeDNS)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if lookups := z.seenLookups(); !slices.Contains(lookups, "A "+nsName) {
		t.Fatalf("lookups = %v, want the A record of %s asked on the recursive nameserver", lookups, nsName)
	}
	if got := z.authoritativeQueries(); got != 1 {
		t.Fatalf("authoritative queries = %d, want 1", got)
	}
}

// The failure names the nameserver, not only the address it resolved to.
func TestFailureNamesTheNameserver(t *testing.T) {
	z := &fakeZone{value: "some-other-value", nsNames: []string{nsName}, a: []string{"127.0.0.1"}}
	addr := startServer(t, z.ServeDNS)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if ready {
		t.Fatalf("Ready = true, detail = %q", detail)
	}
	if !strings.Contains(detail, "NS "+strings.TrimSuffix(nsName, ".")+":") {
		t.Fatalf("detail = %q, want it to name %s", detail, nsName)
	}
}

// A dual-stack nameserver whose addresses come from the recursive nameservers
// is asked in the order the system resolver would give, which for ::1 and
// 127.0.0.1 is IPv6 first (RFC 6724 gives ::1 the highest precedence). The
// server on 127.0.0.1 holds another value for the challenge: asking it would
// fail the check.
func TestDualStackNameserverOfTheRecursiveNameserversIsAskedOverIPv6First(t *testing.T) {
	v4 := &fakeZone{value: "the-value-on-ipv4", aa: true, nsNames: []string{nsName}, a: []string{"127.0.0.1"}, aaaa: []string{"::1"}}
	v6 := &fakeZone{value: txtValue, aa: true}
	addr := startDualStackServers(t, v4, v6)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if lookups := v4.seenLookups(); !slices.Contains(lookups, "A "+nsName) || !slices.Contains(lookups, "AAAA "+nsName) {
		t.Fatalf("lookups = %v, want both address families looked up", lookups)
	}
	if got4, got6 := v4.authoritativeQueries(), v6.authoritativeQueries(); got4 != 0 || got6 != 1 {
		t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want 0 and 1", got4, got6)
	}
}

// A nameserver that only has an IPv6 address is found and asked.
func TestIPv6OnlyNameserverIsQueried(t *testing.T) {
	v4 := &fakeZone{value: "the-value-on-ipv4", aa: true, nsNames: []string{nsName}, aaaa: []string{"::1"}}
	v6 := &fakeZone{value: txtValue, aa: true}
	addr := startDualStackServers(t, v4, v6)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if got4, got6 := v4.authoritativeQueries(), v6.authoritativeQueries(); got4 != 0 || got6 != 1 {
		t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want 0 and 1", got4, got6)
	}
}

func TestQueryIsSentOnceMoreAfterATimeout(t *testing.T) {
	t.Parallel()

	z := &fakeZone{value: txtValue, aa: true, drop: 1}
	addr := startServer(t, z.ServeDNS)

	opts := authoritativeOptions(addr)
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if got := z.authoritativeQueries(); got != 2 {
		t.Fatalf("authoritative queries = %d, want the query and one retry", got)
	}
}

// A nameserver that never answers fails the check as it did, after one retry
// and no more.
func TestTwoTimeoutsFailTheCheck(t *testing.T) {
	t.Parallel()

	z := &fakeZone{value: txtValue, aa: true, drop: -1}
	addr := startServer(t, z.ServeDNS)

	opts := authoritativeOptions(addr)
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if ready {
		t.Fatalf("Ready = true, detail = %q", detail)
	}
	if !strings.HasPrefix(detail, "authoritative nameservers: DNS call to "+addr+" failed: ") || !strings.Contains(detail, "timeout") {
		t.Fatalf("detail = %q, want the timeout of the DNS call to %s", detail, addr)
	}
	if strings.Contains(detail, "without AA") {
		t.Fatalf("detail = %q, want no hint when nothing answered", detail)
	}
	if got := z.authoritativeQueries(); got != 2 {
		t.Fatalf("authoritative queries = %d, want the query and one retry", got)
	}
}

// When the IPv6 address times out, the retry goes to the IPv4 address, not to
// the nameserver's next IPv6 address: on a host whose IPv6 is routed but leads
// nowhere that one would time out as well. The next nameserver is then asked
// over IPv4 right away instead of waiting for IPv6 again.
func TestRetryGoesToTheOtherAddressFamily(t *testing.T) {
	t.Parallel()

	v4 := &fakeZone{
		value: txtValue, aa: true,
		nsNames: []string{nsName, nsName2}, a: []string{"127.0.0.1"}, aaaa: []string{"::1", "::1"},
	}
	v6 := &fakeZone{value: txtValue, aa: true, drop: -1}
	addr := startDualStackServers(t, v4, v6)

	opts := authoritativeOptions(addr)
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if got4, got6 := v4.authoritativeQueries(), v6.authoritativeQueries(); got4 != 2 || got6 != 1 {
		t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want 2 and 1", got4, got6)
	}
}

// An address that refuses the query right away, like an IPv6 address on a host
// without an IPv6 route, is skipped and does not use up the retry: the IPv4
// address still gets its second query.
func TestUnreachableAddressDoesNotUseUpTheRetry(t *testing.T) {
	// Not parallel: no other test may open a server while this one counts on a
	// port of ::1 being unused.
	recursive := &fakeZone{nsNames: []string{nsName}, a: []string{"127.0.0.1"}, aaaa: []string{"::1"}}
	addr := startServer(t, recursive.ServeDNS)

	// Nothing listens on this port of ::1, the address that is asked first.
	v4 := &fakeZone{value: txtValue, aa: true, drop: 1}
	port := startIPv4OnlyServer(t, v4)

	opts := authoritativeOptions(addr)
	opts.AuthoritativeNSPort = port
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if got := v4.authoritativeQueries(); got != 2 {
		t.Fatalf("queries to the IPv4 address = %d, want the query and one retry", got)
	}
}

// When the address of the other family cannot be reached, the retry comes back
// to the address that timed out.
func TestRetryComesBackWhenTheOtherFamilyCannotBeReached(t *testing.T) {
	// Not parallel: no other test may open a server while this one counts on a
	// port of 127.0.0.1 being unused.
	recursive := &fakeZone{nsNames: []string{nsName}, a: []string{"127.0.0.1"}, aaaa: []string{"::1"}}
	addr := startServer(t, recursive.ServeDNS)

	// Nothing listens on this port of 127.0.0.1, where the retry goes first.
	v6 := &fakeZone{value: txtValue, aa: true, drop: 1}
	port := startIPv6OnlyServer(t, v6)

	opts := authoritativeOptions(addr)
	opts.AuthoritativeNSPort = port
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}
	if got := v6.authoritativeQueries(); got != 2 {
		t.Fatalf("queries to the IPv6 address = %d, want the query and one retry", got)
	}
}

// An answer that does not fit into a UDP packet is asked for again over TCP,
// on the address that sent it.
func TestTruncatedAnswerIsAskedAgainOverTCP(t *testing.T) {
	cases := []struct {
		name       string
		nsNames, a []string
	}{
		{name: "nameserver given by address"},
		{name: "nameserver resolved on the recursive nameservers", nsNames: []string{nsName}, a: []string{"127.0.0.1"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			z := &fakeZone{value: txtValue, aa: true, nsNames: tc.nsNames, a: tc.a}

			var overUDP, overTCP atomic.Int32
			addr := startServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
				if req.RecursionDesired {
					z.ServeDNS(w, req)
					return
				}
				if _, tcp := w.RemoteAddr().(*net.TCPAddr); tcp {
					overTCP.Add(1)
					z.ServeDNS(w, req)
					return
				}

				// Over UDP the authoritative nameserver only says that the
				// answer is too long.
				overUDP.Add(1)
				m := new(dns.Msg)
				m.SetReply(req)
				m.Authoritative = true
				m.Truncated = true
				_ = w.WriteMsg(m)
			})

			ready, detail := propagated(t, authoritativeOptions(addr))
			if !ready {
				t.Fatalf("Ready = false, detail = %q", detail)
			}
			if udp, tcp := overUDP.Load(), overTCP.Load(); udp != 1 || tcp != 1 {
				t.Fatalf("authoritative queries: UDP = %d, TCP = %d, want 1 and 1", udp, tcp)
			}
		})
	}
}

// A check retries once, not once per nameserver: the second nameserver that
// leaves a query unanswered fails the check as it did before the retry
// existed, so the retry adds one timeout to a check at most.
func TestOnlyOneQueryOfACheckIsRetried(t *testing.T) {
	t.Parallel()

	z := &fakeZone{
		value: txtValue, aa: true, dropNth: []int{1, 3},
		nsNames: []string{nsName, nsName2}, a: []string{"127.0.0.1"},
	}
	addr := startServer(t, z.ServeDNS)

	opts := authoritativeOptions(addr)
	opts.QueryTimeout = shortTimeout
	opts.ExtraTime = time.Hour

	ready, detail := propagated(t, opts)
	if ready {
		t.Fatalf("Ready = true, detail = %q", detail)
	}
	if !strings.Contains(detail, "DNS call to "+strings.TrimSuffix(nsName2, ".")+":") || !strings.Contains(detail, "timeout") {
		t.Fatalf("detail = %q, want the timeout of the DNS call to %s", detail, nsName2)
	}
	if got := z.authoritativeQueries(); got != 3 {
		t.Fatalf("authoritative queries = %d, want 3: one retried and one not", got)
	}
}

// Every nameserver that answered without the flag is named.
func TestHintNamesEveryNameserverWithoutAA(t *testing.T) {
	z := &fakeZone{value: txtValue, nsNames: []string{nsName, nsName2}, a: []string{"127.0.0.1"}}
	addr := startServer(t, z.ServeDNS)

	ready, detail := propagated(t, authoritativeOptions(addr))
	if !ready {
		t.Fatalf("Ready = false, detail = %q", detail)
	}

	_, port, _ := net.SplitHostPort(addr)
	want := "(ns1.nameservers.invalid:" + port + ", ns2.nameservers.invalid:" + port + " " + aaHint + ")"
	if !strings.HasSuffix(detail, want) {
		t.Fatalf("detail = %q, want it to end with %q", detail, want)
	}
}
