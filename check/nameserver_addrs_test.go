package check

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const testNameserver = "ns1.nameservers.invalid."

// startRecursive serves handler over UDP on a loopback port, counts the
// queries it gets and returns its address.
func startRecursive(t *testing.T, handler dns.HandlerFunc) (addr string, queries *atomic.Int32) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}

	queries = new(atomic.Int32)
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		handler(w, req)
	})}

	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	return pc.LocalAddr().String(), queries
}

// addressHandler answers the A and AAAA queries for testNameserver with the
// given addresses, and every other query with an empty answer.
func addressHandler(a, aaaa []string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)

		q := req.Question[0]
		if q.Name == testNameserver {
			switch q.Qtype {
			case dns.TypeA:
				for _, ip := range a {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(ip),
					})
				}
			case dns.TypeAAAA:
				for _, ip := range aaaa {
					m.Answer = append(m.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
						AAAA: net.ParseIP(ip),
					})
				}
			}
		}
		_ = w.WriteMsg(m)
	}
}

func rcodeHandler(rcode int) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(req, rcode)
		_ = w.WriteMsg(m)
	}
}

// systemResolver stands in for the system resolver and records what it was
// asked.
type systemResolver struct {
	ips   []net.IP
	err   error
	asked []string
}

func (r *systemResolver) lookup(_ context.Context, network, host string) ([]net.IP, error) {
	r.asked = append(r.asked, network+" "+host)
	return r.ips, r.err
}

func parseIPs(ips ...string) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.ParseIP(ip))
	}
	return out
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.String())
	}
	return out
}

func testClient(recursive ...string) *client {
	return newClient(Options{Value: "v", RecursiveNameservers: recursive, QueryTimeout: time.Second})
}

// Without configured recursive nameservers the name goes to the system
// resolver, as it did when the dialer resolved it, and no DNS query is sent
// for it. The addresses come back IPv4 first, in the resolver's order within
// a family.
func TestNameserverAddrsWithoutRecursiveNameserversAsksTheSystemResolver(t *testing.T) {
	addr, queries := startRecursive(t, addressHandler([]string{"192.0.2.99"}, nil))

	c := testClient()
	// The system resolvers newClient read from resolv.conf must not be asked
	// either: point them at the fake to see that nothing arrives.
	c.recursive = []string{addr}

	system := &systemResolver{ips: parseIPs("2001:db8::1", "192.0.2.1", "2001:db8::2", "::ffff:192.0.2.2")}
	c.lookupIP = system.lookup

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}

	want := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}
	if got := addrStrings(addrs); !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
	if want := []string{"ip ns1.nameservers.invalid"}; !slices.Equal(system.asked, want) {
		t.Fatalf("system resolver was asked %v, want %v", system.asked, want)
	}
	if got := queries.Load(); got != 0 {
		t.Fatalf("recursive nameserver got %d queries, want 0", got)
	}
}

func TestNameserverAddrsAsksTheConfiguredRecursiveNameservers(t *testing.T) {
	addr, _ := startRecursive(t, addressHandler([]string{"192.0.2.1", "192.0.2.2"}, []string{"2001:db8::1"}))

	c := testClient(addr)
	system := &systemResolver{ips: parseIPs("198.18.0.1")}
	c.lookupIP = system.lookup

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}

	want := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}
	if got := addrStrings(addrs); !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
	if len(system.asked) != 0 {
		t.Fatalf("system resolver was asked %v, want nothing", system.asked)
	}
}

// Once an IPv6 address answered where IPv4 timed out, the order turns around.
func TestNameserverAddrsPutsIPv6FirstAfterIPv4TimedOut(t *testing.T) {
	addr, _ := startRecursive(t, addressHandler([]string{"192.0.2.1"}, []string{"2001:db8::1"}))

	c := testClient(addr)
	c.ipv6First = true

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got, want := addrStrings(addrs), []string{"2001:db8::1", "192.0.2.1"}; !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
}

// A recursive nameserver that knows no address for the name, for example one
// that only serves the zone itself, leaves the lookup to the system resolver,
// which is what resolved the name before.
func TestNameserverAddrsFallsBackToTheSystemResolver(t *testing.T) {
	cases := []struct {
		name    string
		handler dns.HandlerFunc
	}{
		{name: "no records", handler: addressHandler(nil, nil)},
		{name: "refused", handler: rcodeHandler(dns.RcodeRefused)},
		{name: "NXDOMAIN", handler: rcodeHandler(dns.RcodeNameError)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := startRecursive(t, tc.handler)

			c := testClient(addr)
			system := &systemResolver{ips: parseIPs("192.0.2.7")}
			c.lookupIP = system.lookup

			addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
			if err != nil {
				t.Fatalf("nameserverAddrs: %v", err)
			}
			if got, want := addrStrings(addrs), []string{"192.0.2.7"}; !slices.Equal(got, want) {
				t.Fatalf("addresses = %v, want %v", got, want)
			}
		})
	}
}

// The AAAA lookup stays on the recursive nameserver that had the A records,
// also when the name has no AAAA record: going on to the other nameservers
// would cost a timeout for every nameserver of the zone when one is down.
func TestNameserverAddrsAsksOnlyOneRecursiveNameserverForAAAA(t *testing.T) {
	first, _ := startRecursive(t, addressHandler([]string{"192.0.2.1"}, nil))
	second, queries := startRecursive(t, addressHandler([]string{"192.0.2.2"}, []string{"2001:db8::2"}))

	c := testClient(first, second)

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got, want := addrStrings(addrs), []string{"192.0.2.1"}; !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
	if got := queries.Load(); got != 0 {
		t.Fatalf("second recursive nameserver got %d queries, want 0", got)
	}
}

// A recursive nameserver without records for the name does not settle the
// lookup: the next one is asked, as for every other query of the check.
func TestNameserverAddrsGoesOnToTheNextRecursiveNameserver(t *testing.T) {
	cases := []struct {
		name    string
		handler dns.HandlerFunc
	}{
		{name: "no records", handler: addressHandler(nil, nil)},
		{name: "SERVFAIL", handler: rcodeHandler(dns.RcodeServerFailure)},
		{name: "refused", handler: rcodeHandler(dns.RcodeRefused)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, _ := startRecursive(t, tc.handler)
			second, _ := startRecursive(t, addressHandler([]string{"192.0.2.2"}, []string{"2001:db8::2"}))

			c := testClient(first, second)

			addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
			if err != nil {
				t.Fatalf("nameserverAddrs: %v", err)
			}
			if got, want := addrStrings(addrs), []string{"192.0.2.2", "2001:db8::2"}; !slices.Equal(got, want) {
				t.Fatalf("addresses = %v, want %v", got, want)
			}
		})
	}
}

// A nameserver that only has AAAA records is found too.
func TestNameserverAddrsFindsAnIPv6OnlyNameserver(t *testing.T) {
	first, _ := startRecursive(t, addressHandler(nil, nil))
	second, _ := startRecursive(t, addressHandler(nil, []string{"2001:db8::2"}))

	c := testClient(first, second)

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got, want := addrStrings(addrs), []string{"2001:db8::2"}; !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
}

// A nameserver given as an address needs no lookup at all.
func TestNameserverAddrsKeepsAnIPLiteral(t *testing.T) {
	for _, literal := range []string{"192.0.2.1", "2001:db8::1"} {
		addr, queries := startRecursive(t, addressHandler(nil, nil))

		c := testClient(addr)
		system := &systemResolver{}
		c.lookupIP = system.lookup

		addrs, _, err := c.nameserverAddrs(t.Context(), literal+".")
		if err != nil {
			t.Fatalf("nameserverAddrs(%s): %v", literal, err)
		}
		if got := addrStrings(addrs); !slices.Equal(got, []string{literal}) {
			t.Fatalf("addresses = %v, want %s", got, literal)
		}
		if queries.Load() != 0 || len(system.asked) != 0 {
			t.Fatalf("%s was looked up: %d queries, system resolver asked %v", literal, queries.Load(), system.asked)
		}
	}
}

func TestNameserverAddrsReportsANameWithoutAddress(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", Name: "ns1.nameservers.invalid", IsNotFound: true}

	for _, system := range []*systemResolver{{err: notFound}, {}} {
		c := testClient()
		c.lookupIP = system.lookup

		addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
		if err == nil {
			t.Fatalf("addresses = %v, want an error", addrs)
		}
		if system.err != nil && !errors.Is(err, system.err) {
			t.Fatalf("err = %v, want it to wrap %v", err, system.err)
		}
	}
}

// A recursive nameserver that leaves the AAAA lookup unanswered is waited for
// once in a check, not once for every nameserver of the zone.
func TestNameserverAddrsWaitsForAAAAOnlyOnce(t *testing.T) {
	t.Parallel()

	answer := addressHandler([]string{"192.0.2.1"}, nil)
	aaaa := new(atomic.Int32)
	addr, _ := startRecursive(t, func(w dns.ResponseWriter, req *dns.Msg) {
		if req.Question[0].Qtype == dns.TypeAAAA {
			aaaa.Add(1)
			return
		}
		answer(w, req)
	})

	c := testClient(addr)

	for range 2 {
		addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
		if err != nil {
			t.Fatalf("nameserverAddrs: %v", err)
		}
		if got, want := addrStrings(addrs), []string{"192.0.2.1"}; !slices.Equal(got, want) {
			t.Fatalf("addresses = %v, want %v", got, want)
		}
	}
	if got := aaaa.Load(); got != 1 {
		t.Fatalf("AAAA lookups = %d, want 1", got)
	}
}

// A recursive nameserver that does not answer is waited for once in a check:
// the name it was asked for and the names after it go to the system resolver.
// One that answers without records is not waited for at all.
func TestNameserverAddrsWaitsForASilentRecursiveNameserverOnlyOnce(t *testing.T) {
	t.Parallel()

	first, firstQueries := startRecursive(t, addressHandler(nil, nil))
	second, secondQueries := startRecursive(t, func(dns.ResponseWriter, *dns.Msg) {})

	c := testClient(first, second)
	system := &systemResolver{ips: parseIPs("192.0.2.7")}
	c.lookupIP = system.lookup

	for _, name := range []string{testNameserver, "ns2.nameservers.invalid."} {
		addrs, _, err := c.nameserverAddrs(t.Context(), name)
		if err != nil {
			t.Fatalf("nameserverAddrs(%s): %v", name, err)
		}
		if got, want := addrStrings(addrs), []string{"192.0.2.7"}; !slices.Equal(got, want) {
			t.Fatalf("addresses of %s = %v, want %v", name, got, want)
		}
	}

	if got := secondQueries.Load(); got != 1 {
		t.Fatalf("silent recursive nameserver got %d queries, want 1", got)
	}
	if got := firstQueries.Load(); got != 1 {
		t.Fatalf("first recursive nameserver got %d queries, want 1", got)
	}
	if want := []string{"ip ns1.nameservers.invalid", "ip ns2.nameservers.invalid"}; !slices.Equal(system.asked, want) {
		t.Fatalf("system resolver was asked %v, want %v", system.asked, want)
	}
}

// The system resolver the client is built with resolves a name without any
// DNS query here: localhost comes from the hosts file. Its IPv4 address comes
// first whatever order the resolver gives.
func TestNameserverAddrsThroughTheSystemResolver(t *testing.T) {
	addrs, _, err := testClient().nameserverAddrs(t.Context(), "localhost.")
	if err != nil {
		t.Skipf("the system resolver does not know localhost: %v", err)
	}
	got := addrStrings(addrs)
	if !slices.Contains(got, "127.0.0.1") {
		t.Skipf("localhost has no IPv4 address here: %v", got)
	}
	if got[0] != "127.0.0.1" {
		t.Fatalf("addresses = %v, want 127.0.0.1 first", got)
	}
}

// A recursive nameserver that fails a lookup right away, like one whose port
// is closed, costs no time and does not end the lookups: the next one is
// asked, for this name and for the later ones.
func TestNameserverAddrsGoesOnAfterARecursiveNameserverThatCannotBeReached(t *testing.T) {
	// A port nothing listens on: the socket is closed again before the lookup.
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	first := closed.LocalAddr().String()
	_ = closed.Close()

	second, queries := startRecursive(t, addressHandler([]string{"192.0.2.2"}, nil))

	c := testClient(first, second)
	system := &systemResolver{ips: parseIPs("198.18.0.1")}
	c.lookupIP = system.lookup

	for range 2 {
		addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
		if err != nil {
			t.Fatalf("nameserverAddrs: %v", err)
		}
		if got, want := addrStrings(addrs), []string{"192.0.2.2"}; !slices.Equal(got, want) {
			t.Fatalf("addresses = %v, want %v", got, want)
		}
	}
	if got := queries.Load(); got != 4 {
		t.Fatalf("second recursive nameserver got %d queries, want an A and an AAAA lookup for each name", got)
	}
	if len(system.asked) != 0 {
		t.Fatalf("system resolver was asked %v, want nothing", system.asked)
	}
}

// The recursive nameservers can return addresses this host cannot reach where
// the system resolver knows one it can: behind NAT64 a plain resolver gives
// the A record of an IPv4-only nameserver, and only the system resolver the
// address that leads there. The check passed on the system resolver's address
// before, so it is asked when none of the others can be reached.
func TestQueryAuthoritativeAsksTheSystemResolverWhenNoAddressCanBeReached(t *testing.T) {
	// The nameserver answers on ::1 only. Nothing listens on the same port of
	// 127.0.0.1, the address the recursive nameserver gives.
	var (
		pc   net.PacketConn
		port string
	)
	for range 20 {
		conn, err := net.ListenPacket("udp", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback address: %v", err)
		}
		_, port, _ = net.SplitHostPort(conn.LocalAddr().String())

		probe, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			_ = conn.Close()
			continue
		}
		_ = probe.Close()
		pc = conn
		break
	}
	if pc == nil {
		t.Fatal("found no port of ::1 that is unused on 127.0.0.1")
	}

	const fqdn = "_acme-challenge.example.com."
	authoritative := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Authoritative = true
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{"v"},
		})
		_ = w.WriteMsg(m)
	})}
	go func() { _ = authoritative.ActivateAndServe() }()
	t.Cleanup(func() { _ = authoritative.Shutdown() })

	recursive, _ := startRecursive(t, addressHandler([]string{"127.0.0.1"}, nil))

	c := testClient(recursive)
	c.nsPort = port
	system := &systemResolver{ips: parseIPs("127.0.0.1", "::1")}
	c.lookupIP = system.lookup

	r, err := c.queryAuthoritative(t.Context(), fqdn, testNameserver)
	if err != nil {
		t.Fatalf("queryAuthoritative: %v", err)
	}
	if !containsTXT(r, "v") {
		t.Fatalf("answer = %v, want the TXT record", r)
	}
	if want := []string{"ip ns1.nameservers.invalid"}; !slices.Equal(system.asked, want) {
		t.Fatalf("system resolver was asked %v, want %v", system.asked, want)
	}
	if c.retried {
		t.Fatal("the retry was used up although nothing timed out")
	}
}
