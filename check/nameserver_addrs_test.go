package check

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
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

// testClient is a client with a query timeout of one second. Its extra time
// does not run out while a test waits for timeouts, so that no test depends on
// how fast the machine is; the tests of the extra time set it themselves. It
// reaches IPv6 addresses from a global IPv6 address, so that addresses from
// the recursive nameservers are asked IPv6 first whatever this host has.
func testClient(recursive ...string) *client {
	c := newClient(Options{Value: "v", RecursiveNameservers: recursive, QueryTimeout: time.Second})
	c.extraUntil = time.Now().Add(time.Hour)
	c.lateUntil = c.extraUntil.Add(time.Hour)
	c.sourceAddr = sourceFrom("2001:db8:ffff::1")
	return c
}

// sourceFrom stands in for the kernel's choice of source address: IPv6
// destinations are reached from src, IPv4 ones from 192.0.2.254. An empty src
// means no IPv6 route.
func sourceFrom(src string) func(netip.Addr) (netip.Addr, bool) {
	return func(dst netip.Addr) (netip.Addr, bool) {
		if dst.Is4() {
			return netip.MustParseAddr("192.0.2.254"), true
		}
		if src == "" {
			return netip.Addr{}, false
		}
		return netip.MustParseAddr(src), true
	}
}

// Without configured recursive nameservers the name goes to the system
// resolver, as it did when the dialer resolved it, and no DNS query is sent
// for it. The addresses come back in the resolver's order, whichever family
// it puts first.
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

	want := []string{"2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"}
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

// The A and the AAAA records come in two answers: from a global IPv6 address
// the IPv6 addresses go first, each family in the order of its answer.
func TestNameserverAddrsAsksTheConfiguredRecursiveNameservers(t *testing.T) {
	addr, _ := startRecursive(t, addressHandler([]string{"192.0.2.1", "192.0.2.2"}, []string{"2001:db8::1"}))

	c := testClient(addr)
	system := &systemResolver{ips: parseIPs("198.18.0.1")}
	c.lookupIP = system.lookup

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}

	want := []string{"2001:db8::1", "192.0.2.1", "192.0.2.2"}
	if got := addrStrings(addrs); !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
	if len(system.asked) != 0 {
		t.Fatalf("system resolver was asked %v, want nothing", system.asked)
	}
}

// Once the retry got its answer from the other address family, that family
// comes first for the rest of the check, whoever resolved the name. The order
// within a family stays the resolver's.
func TestNameserverAddrsPutsTheFamilyThatAnsweredTheRetryFirst(t *testing.T) {
	recursive, _ := startRecursive(t, addressHandler([]string{"192.0.2.1", "192.0.2.2"}, []string{"2001:db8::1"}))

	cases := []struct {
		name      string
		recursive []string
		system    []net.IP
		answered  family
		want      []string
	}{
		{
			name:     "system resolver, IPv4 answered",
			system:   parseIPs("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"),
			answered: ipv4,
			want:     []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"},
		},
		{
			name:     "system resolver, IPv6 answered",
			system:   parseIPs("192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2"),
			answered: ipv6,
			want:     []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"},
		},
		{
			name:      "recursive nameserver, IPv4 answered",
			recursive: []string{recursive},
			answered:  ipv4,
			want:      []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"},
		},
		{
			name:      "recursive nameserver, IPv6 answered",
			recursive: []string{recursive},
			answered:  ipv6,
			want:      []string{"2001:db8::1", "192.0.2.1", "192.0.2.2"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(tc.recursive...)
			c.lookupIP = (&systemResolver{ips: tc.system}).lookup
			c.answered = tc.answered

			addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
			if err != nil {
				t.Fatalf("nameserverAddrs: %v", err)
			}
			if got := addrStrings(addrs); !slices.Equal(got, tc.want) {
				t.Fatalf("addresses = %v, want %v", got, tc.want)
			}
		})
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
			if got, want := addrStrings(addrs), []string{"2001:db8::2", "192.0.2.2"}; !slices.Equal(got, want) {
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
// DNS query here: localhost comes from the hosts file. The addresses are the
// ones the resolver gives, in its order.
func TestNameserverAddrsThroughTheSystemResolver(t *testing.T) {
	ips, err := net.DefaultResolver.LookupIP(t.Context(), "ip", "localhost")
	if err != nil {
		t.Skipf("the system resolver does not know localhost: %v", err)
	}
	var want []string
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			want = append(want, addr.Unmap().String())
		}
	}

	addrs, onRecursive, err := testClient().nameserverAddrs(t.Context(), "localhost.")
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got := addrStrings(addrs); !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want the system resolver's %v", got, want)
	}
	if onRecursive {
		t.Fatal("onRecursive = true without configured recursive nameservers")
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
	// Started first, so that it cannot take the port probed below.
	recursive, _ := startRecursive(t, addressHandler([]string{"127.0.0.1"}, nil))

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

const testChallenge = "_acme-challenge.example.com."

// listenOn opens a UDP socket on the same port of every host, a port the
// system picks, and returns the sockets in the order of the hosts. It skips
// the test on a machine that lacks one of the addresses.
func listenOn(t *testing.T, hosts ...string) (conns []net.PacketConn, port string) {
	t.Helper()

	for _, host := range hosts {
		probe, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Skipf("this machine has no address %s: %v", host, err)
		}
		_ = probe.Close()
	}

	for range 20 {
		conns, port = conns[:0], "0"

		for _, host := range hosts {
			pc, err := net.ListenPacket("udp", net.JoinHostPort(host, port))
			if err != nil {
				// The port of the first host is taken on this one: try another.
				break
			}
			_, port, _ = net.SplitHostPort(pc.LocalAddr().String())
			conns = append(conns, pc)
		}

		if len(conns) == len(hosts) {
			return conns, port
		}
		for _, pc := range conns {
			_ = pc.Close()
		}
	}

	t.Fatalf("found no port that is free on all of %v", hosts)
	return nil, ""
}

// serveUDP serves handler on pc until the test ends and counts the queries.
func serveUDP(t *testing.T, pc net.PacketConn, handler dns.HandlerFunc) *atomic.Int32 {
	t.Helper()

	queries := new(atomic.Int32)
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		handler(w, req)
	})}

	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	return queries
}

// txtHandler is an authoritative nameserver that holds value for every name.
func txtHandler(value string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Authoritative = true
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{value},
		})
		_ = w.WriteMsg(m)
	}
}

// silent is a nameserver that leaves every query unanswered.
func silent(dns.ResponseWriter, *dns.Msg) {}

// systemClient is a client without configured recursive nameservers. Its
// system resolver gives ips for every name, and the authoritative nameservers
// are asked on port.
func systemClient(port string, ips ...string) *client {
	c := testClient()
	c.nsPort = port
	c.lookupIP = (&systemResolver{ips: parseIPs(ips...)}).lookup
	return c
}

// The first query goes to the address the system resolver puts first, whatever
// its family: that is where the dialer sent it when it was given the name.
func TestQueryAuthoritativeAsksInTheSystemResolversOrder(t *testing.T) {
	conns, port := listenOn(t, "127.0.0.1", "::1")
	v4 := serveUDP(t, conns[0], txtHandler("on-ipv4"))
	v6 := serveUDP(t, conns[1], txtHandler("on-ipv6"))

	cases := []struct {
		name         string
		ips          []string
		want         string
		want4, want6 int32
	}{
		{name: "IPv6 first", ips: []string{"::1", "127.0.0.1"}, want: "on-ipv6", want6: 1},
		{name: "IPv4 first", ips: []string{"127.0.0.1", "::1"}, want: "on-ipv4", want4: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before4, before6 := v4.Load(), v6.Load()

			c := systemClient(port, tc.ips...)

			r, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
			if err != nil {
				t.Fatalf("queryAuthoritative: %v", err)
			}
			if !containsTXT(r, tc.want) {
				t.Fatalf("answer = %v, want the record %q", r, tc.want)
			}
			if got4, got6 := v4.Load()-before4, v6.Load()-before6; got4 != tc.want4 || got6 != tc.want6 {
				t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want %d and %d", got4, got6, tc.want4, tc.want6)
			}
			if c.retried || c.answered != noFamily {
				t.Fatalf("retried = %v, answered = %v, want neither without a timeout", c.retried, c.answered)
			}
		})
	}
}

// When the first address times out, the retry goes to the other family, and
// the next nameserver of the check is asked over that family right away: the
// one that timed out would time out again, with no retry left.
func TestQueryAuthoritativeRetriesOnTheOtherFamily(t *testing.T) {
	cases := []struct {
		name string
		// ips is the system resolver's order: the family that is silent first.
		ips    []string
		silent family
	}{
		{name: "IPv6 times out", ips: []string{"::1", "127.0.0.1"}, silent: ipv6},
		{name: "IPv4 times out", ips: []string{"127.0.0.1", "::1"}, silent: ipv4},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conns, port := listenOn(t, "127.0.0.1", "::1")
			dead, alive := conns[0], conns[1]
			if tc.silent == ipv6 {
				dead, alive = conns[1], conns[0]
			}
			deadQueries := serveUDP(t, dead, silent)
			aliveQueries := serveUDP(t, alive, txtHandler("v"))

			c := systemClient(port, tc.ips...)

			for i, ns := range []string{testNameserver, "ns2.nameservers.invalid."} {
				r, err := c.queryAuthoritative(t.Context(), testChallenge, ns)
				if err != nil {
					t.Fatalf("queryAuthoritative(%s): %v", ns, err)
				}
				if !containsTXT(r, "v") {
					t.Fatalf("answer of %s = %v, want the TXT record", ns, r)
				}
				if got, want := aliveQueries.Load(), int32(i+1); got != want {
					t.Fatalf("after %s: queries to the family that answers = %d, want %d", ns, got, want)
				}
				if got := deadQueries.Load(); got != 1 {
					t.Fatalf("after %s: queries to the silent family = %d, want 1", ns, got)
				}
			}

			if !c.retried || c.answered != tc.silent.other() {
				t.Fatalf("retried = %v, answered = %v, want the retry used and family %v remembered",
					c.retried, c.answered, tc.silent.other())
			}
		})
	}
}

// A nameserver with addresses of one family only gets its retry on the next
// address, and no family is put first after it.
func TestQueryAuthoritativeRetriesOnTheNextAddressOfTheSameFamily(t *testing.T) {
	t.Parallel()

	conns, port := listenOn(t, "127.0.0.1", "127.0.0.2")
	first := serveUDP(t, conns[0], silent)
	second := serveUDP(t, conns[1], txtHandler("v"))

	c := systemClient(port, "127.0.0.1", "127.0.0.2")

	r, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if err != nil {
		t.Fatalf("queryAuthoritative: %v", err)
	}
	if !containsTXT(r, "v") {
		t.Fatalf("answer = %v, want the TXT record", r)
	}
	if got1, got2 := first.Load(), second.Load(); got1 != 1 || got2 != 1 {
		t.Fatalf("queries: first address = %d, second address = %d, want 1 and 1", got1, got2)
	}
	if !c.retried || c.answered != noFamily {
		t.Fatalf("retried = %v, answered = %v, want the retry used and no family remembered", c.retried, c.answered)
	}
}

// The other family goes before the next address of the family that timed out.
func TestQueryAuthoritativeRetriesOnTheOtherFamilyBeforeTheSameOne(t *testing.T) {
	t.Parallel()

	conns, port := listenOn(t, "127.0.0.1", "127.0.0.2", "::1")
	first := serveUDP(t, conns[0], silent)
	sameFamily := serveUDP(t, conns[1], txtHandler("same-family"))
	otherFamily := serveUDP(t, conns[2], txtHandler("other-family"))

	c := systemClient(port, "127.0.0.1", "127.0.0.2", "::1")

	r, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if err != nil {
		t.Fatalf("queryAuthoritative: %v", err)
	}
	if !containsTXT(r, "other-family") {
		t.Fatalf("answer = %v, want the record of the IPv6 address", r)
	}
	if got1, got2, got3 := first.Load(), sameFamily.Load(), otherFamily.Load(); got1 != 1 || got2 != 0 || got3 != 1 {
		t.Fatalf("queries: 127.0.0.1 = %d, 127.0.0.2 = %d, ::1 = %d, want 1, 0 and 1", got1, got2, got3)
	}
}

// Both families silent: the query fails after the first query and one retry,
// with the timeout as its error.
func TestQueryAuthoritativeFailsWhenTheOtherFamilyTimesOutToo(t *testing.T) {
	t.Parallel()

	conns, port := listenOn(t, "127.0.0.1", "::1")
	v4 := serveUDP(t, conns[0], silent)
	v6 := serveUDP(t, conns[1], silent)

	c := systemClient(port, "::1", "127.0.0.1")

	_, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if !isTimeout(err) {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if got4, got6 := v4.Load(), v6.Load(); got4 != 1 || got6 != 1 {
		t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want 1 and 1", got4, got6)
	}
	if c.answered != noFamily {
		t.Fatalf("answered = %v, want no family remembered when none answered", c.answered)
	}
}

// The steps that can make a check longer end with the extra time, which is two
// query timeouts from the start of the check.
func TestExtraContextEndsWithTheExtraTime(t *testing.T) {
	before := time.Now()
	c := newClient(Options{Value: "v", QueryTimeout: time.Second})
	after := time.Now()

	const window = 2 * time.Second // testClient sets a query timeout of one second
	if c.extraUntil.Before(before.Add(window)) || c.extraUntil.After(after.Add(window)) {
		t.Fatalf("extra time ends %v after the start, want %v", c.extraUntil.Sub(before), window)
	}

	extra, cancel, ok := c.extraContext(t.Context())
	if !ok {
		t.Fatal("ok = false while the extra time lasts")
	}
	defer cancel()
	if deadline, has := extra.Deadline(); !has || !deadline.Equal(c.extraUntil) {
		t.Fatalf("deadline = %v (%v), want the end of the extra time %v", deadline, has, c.extraUntil)
	}

	c.extraUntil = time.Now()
	if _, _, ok := c.extraContext(t.Context()); ok {
		t.Fatal("ok = true after the extra time")
	}
}

// Once the extra time is over a query that times out is not sent again: the
// check fails on the first timeout, as it did before there was a retry.
func TestQueryAuthoritativeDoesNotRetryAfterTheExtraTime(t *testing.T) {
	t.Parallel()

	conns, port := listenOn(t, "127.0.0.1", "::1")
	v4 := serveUDP(t, conns[0], txtHandler("v"))
	v6 := serveUDP(t, conns[1], silent)

	c := systemClient(port, "::1", "127.0.0.1")
	c.extraUntil = time.Now()

	_, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if !isTimeout(err) {
		t.Fatalf("err = %v, want the timeout of the first query", err)
	}
	if got4, got6 := v4.Load(), v6.Load(); got4 != 0 || got6 != 1 {
		t.Fatalf("queries: IPv4 = %d, IPv6 = %d, want 0 and 1", got4, got6)
	}
	if c.retried {
		t.Fatal("the retry was used after the extra time")
	}
}

// Once the extra time is over the names go to the system resolver, also with
// configured recursive nameservers, which are not asked any more.
func TestNameserverAddrsAsksTheSystemResolverAfterTheExtraTime(t *testing.T) {
	recursive, queries := startRecursive(t, addressHandler([]string{"192.0.2.1"}, []string{"2001:db8::1"}))

	c := testClient(recursive)
	system := &systemResolver{ips: parseIPs("192.0.2.7")}
	c.lookupIP = system.lookup
	c.extraUntil = time.Now()

	addrs, onRecursive, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got, want := addrStrings(addrs), []string{"192.0.2.7"}; !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
	if onRecursive {
		t.Fatal("onRecursive = true for addresses of the system resolver")
	}
	if got := queries.Load(); got != 0 {
		t.Fatalf("recursive nameserver got %d queries, want 0", got)
	}
}

// Once the retry was taken, or the lookups on the recursive nameservers timed
// out or took a query timeout in all, the rest of the check has to be over by
// the late deadline, half a query timeout after the extra time. A check that
// waited for none of them is not bounded.
func TestLateContextBoundsTheCheckOnlyAfterAnExtraWait(t *testing.T) {
	c := newClient(Options{Value: "v", QueryTimeout: time.Second})
	if got, want := c.lateUntil.Sub(c.extraUntil), 500*time.Millisecond; got != want {
		t.Fatalf("late deadline is %v after the extra time, want %v", got, want)
	}

	ctx, cancel := c.lateContext(context.Background())
	cancel()
	if deadline, has := ctx.Deadline(); has {
		t.Fatalf("deadline = %v without an extra wait, want none", deadline)
	}

	cases := []struct {
		name string
		set  func(*client)
	}{
		{name: "retry", set: func(c *client) { c.retried = true }},
		{name: "address lookup timed out", set: func(c *client) { c.noLookups = true }},
		{name: "AAAA lookup timed out", set: func(c *client) { c.noAAAA = true }},
		{name: "lookups took a query timeout", set: func(c *client) { c.lookupTime = c.timeout }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient()
			tc.set(c)

			ctx, cancel := c.lateContext(context.Background())
			defer cancel()
			if deadline, has := ctx.Deadline(); !has || !deadline.Equal(c.lateUntil) {
				t.Fatalf("deadline = %v (%v), want the late deadline %v", deadline, has, c.lateUntil)
			}
		})
	}
}

// After the retry a nameserver is not asked past the late deadline: the query
// fails without being sent. Before any extra wait the deadline does not apply.
func TestQueryAuthoritativeStopsAtTheLateDeadlineAfterTheRetry(t *testing.T) {
	conns, port := listenOn(t, "127.0.0.1")
	queries := serveUDP(t, conns[0], txtHandler("v"))

	c := systemClient(port, "127.0.0.1")
	c.lateUntil = time.Now()

	r, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if err != nil {
		t.Fatalf("queryAuthoritative before any extra wait: %v", err)
	}
	if !containsTXT(r, "v") {
		t.Fatalf("answer = %v, want the TXT record", r)
	}

	c.retried = true

	_, err = c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if !isTimeout(err) {
		t.Fatalf("err = %v, want a timeout after the late deadline", err)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("queries = %d, want 1: none after the late deadline", got)
	}
}

// The system resolver is bounded by the late deadline too once a lookup on
// the recursive nameservers timed out.
func TestSystemAddrsEndsByTheLateDeadline(t *testing.T) {
	c := testClient()
	c.noLookups = true
	c.lateUntil = time.Now().Add(100 * time.Millisecond)

	var deadline time.Time
	c.lookupIP = func(ctx context.Context, _, _ string) ([]net.IP, error) {
		deadline, _ = ctx.Deadline()
		return parseIPs("192.0.2.7"), nil
	}

	if _, err := c.systemAddrs(t.Context(), testNameserver); err != nil {
		t.Fatalf("systemAddrs: %v", err)
	}
	if !deadline.Equal(c.lateUntil) {
		t.Fatalf("lookup deadline = %v, want the late deadline %v", deadline, c.lateUntil)
	}
}

// Addresses from the recursive nameservers are put in the order the system
// resolver would give: IPv6 first only where RFC 6724's default policy puts it
// first, which depends on the address the host reaches it from.
func TestSystemOrderFollowsTheSourceAddress(t *testing.T) {
	v6 := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	ipv6First := []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"}
	ipv4First := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}

	cases := []struct {
		name string
		src  string
		want []string
	}{
		{name: "global IPv6 source", src: "2001:db8:ffff::1", want: ipv6First},
		{name: "unique local source", src: "fd00::1", want: ipv4First},
		{name: "link-local source", src: "fe80::1", want: ipv4First},
		{name: "6to4 source", src: "2002:c000:201::1", want: ipv4First},
		{name: "Teredo source", src: "2001:0:4136:e378::1", want: ipv4First},
		{name: "no IPv6 route", src: "", want: ipv4First},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient()
			c.sourceAddr = sourceFrom(tc.src)

			got := addrStrings(c.systemOrder(slices.Clone(v6), slices.Clone(v4)))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("order = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("one family only", func(t *testing.T) {
		c := testClient()
		c.sourceAddr = func(netip.Addr) (netip.Addr, bool) {
			t.Fatal("the source address was looked up for a single family")
			return netip.Addr{}, false
		}
		if got := addrStrings(c.systemOrder(nil, slices.Clone(v4))); !slices.Equal(got, addrStrings(v4)) {
			t.Fatalf("order = %v, want %v", got, v4)
		}
		if got := addrStrings(c.systemOrder(slices.Clone(v6), nil)); !slices.Equal(got, addrStrings(v6)) {
			t.Fatalf("order = %v, want %v", got, v6)
		}
	})

	t.Run("loopback", func(t *testing.T) {
		if !preferIPv6(netip.IPv6Loopback(), netip.IPv6Loopback()) {
			t.Fatal("::1 reached from ::1 is not put before IPv4")
		}
	})
}

// On a host whose IPv6 address is a unique local one, a dual-stack nameserver
// resolved on the recursive nameservers is asked over IPv4 first, as the
// system resolver would.
func TestNameserverAddrsAsksIPv4FirstFromAUniqueLocalAddress(t *testing.T) {
	addr, _ := startRecursive(t, addressHandler([]string{"192.0.2.1"}, []string{"2001:db8::1"}))

	c := testClient(addr)
	c.sourceAddr = sourceFrom("fd00::1")

	addrs, _, err := c.nameserverAddrs(t.Context(), testNameserver)
	if err != nil {
		t.Fatalf("nameserverAddrs: %v", err)
	}
	if got, want := addrStrings(addrs), []string{"192.0.2.1", "2001:db8::1"}; !slices.Equal(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
}

// The kernel's source address is read without sending anything.
func TestSourceAddrOfTheLoopbackAddress(t *testing.T) {
	src, ok := sourceAddr(netip.MustParseAddr("127.0.0.1"))
	if !ok || src != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("source = %v (%v), want 127.0.0.1", src, ok)
	}
}

// When no address from the recursive nameservers can be reached and the
// system resolver fails too, the detail keeps both errors.
func TestQueryAuthoritativeKeepsTheSystemResolversError(t *testing.T) {
	// Started first, so that it cannot take the closed port below.
	recursive, _ := startRecursive(t, addressHandler([]string{"127.0.0.1"}, nil))

	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	_, port, _ := net.SplitHostPort(closed.LocalAddr().String())
	_ = closed.Close()

	c := testClient(recursive)
	c.nsPort = port
	c.lookupIP = (&systemResolver{err: errors.New("lookup failed")}).lookup

	_, err = c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
	if err == nil {
		t.Fatal("err = nil, want the errors of the address and of the system resolver")
	}
	if msg := err.Error(); !strings.Contains(msg, "127.0.0.1:"+port) || !strings.Contains(msg, "system resolver: lookup failed") {
		t.Fatalf("err = %v, want the error of 127.0.0.1:%s and of the system resolver", err, port)
	}
}

// A reply that came back from the nameserver is final even when it cannot be
// used: the next address is not asked to get around it, as main did not.
func TestQueryAuthoritativeDoesNotGoOnAfterAReply(t *testing.T) {
	cases := []struct {
		name  string
		serve func(t *testing.T, pc net.PacketConn)
	}{
		{
			// Nothing listens for TCP on the port of 127.0.0.1: the TCP query
			// that follows the truncated answer is refused.
			name: "truncated answer, TCP refused",
			serve: func(t *testing.T, pc net.PacketConn) {
				serveUDP(t, pc, func(w dns.ResponseWriter, req *dns.Msg) {
					m := new(dns.Msg)
					m.SetReply(req)
					m.Authoritative = true
					m.Truncated = true
					_ = w.WriteMsg(m)
				})
			},
		},
		{
			name: "reply too short to parse",
			serve: func(t *testing.T, pc net.PacketConn) {
				done := make(chan struct{})
				go func() {
					defer close(done)
					buf := make([]byte, 512)
					for {
						_, from, err := pc.ReadFrom(buf)
						if err != nil {
							return
						}
						_, _ = pc.WriteTo([]byte{buf[0], buf[1]}, from)
					}
				}()
				t.Cleanup(func() {
					_ = pc.Close()
					<-done
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conns, port := listenOn(t, "127.0.0.1", "::1")
			tc.serve(t, conns[0])
			v6 := serveUDP(t, conns[1], txtHandler("v"))

			c := systemClient(port, "127.0.0.1", "::1")

			r, err := c.queryAuthoritative(t.Context(), testChallenge, testNameserver)
			if err == nil {
				t.Fatalf("answer = %v, want the error of 127.0.0.1", r)
			}
			if !strings.Contains(err.Error(), "DNS call to ns1.nameservers.invalid:"+port+" failed") {
				t.Fatalf("err = %v, want it to name the nameserver", err)
			}
			if got := v6.Load(); got != 0 {
				t.Fatalf("queries to ::1 = %d, want 0 after the reply of 127.0.0.1", got)
			}
			if c.retried {
				t.Fatal("the retry was used without a timeout")
			}
		})
	}
}
