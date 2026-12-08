// Package check answers dns01.check: it verifies that the challenge TXT record
// is visible before the host tells the ACME server to validate.
//
// It is a standalone port of lego's unexported checkDNSPropagation
// (challenge/dns01/dns_challenge_precheck.go). lego keeps its DNS client in
// challenge/internal, which cannot be imported from outside the lego module,
// so the queries are reimplemented on miekg/dns. The zone apex lookup still
// reuses lego's exported dns01.Client.
//
// Two things differ from lego. The authoritative nameservers are reached by
// address: their names are resolved on the configured recursive nameservers
// when there are any, the addresses are asked in the order the resolver gives
// and one query per check that times out is sent again, to the other address
// family when the nameserver has one. And an answer to an authoritative query
// that lacks the AA flag is pointed out in the detail, because that is what a
// network that intercepts DNS looks like (nginxui/plugin-dns01#9).
package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

// DefaultQueryTimeout bounds a single DNS exchange.
const DefaultQueryTimeout = 10 * time.Second

// defaultResolvConf is the resolver configuration read when the user did not
// configure recursive nameservers.
const defaultResolvConf = "/etc/resolv.conf"

// fallbackNameservers are used when the system resolvers cannot be read.
var fallbackNameservers = []string{
	"1.1.1.1:53",
	"1.0.0.1:53",
	"[2606:4700:4700::1111]:53",
	"[2606:4700:4700::1001]:53",
}

// maxCNAMEDepth stops a CNAME loop from spinning out of control.
const maxCNAMEDepth = 50

// Options describes one propagation check.
type Options struct {
	// FQDN is the challenge record name, with or without a trailing dot.
	FQDN string
	// Value is the expected TXT payload.
	Value string
	// RecursiveNameservers are queried for the recursive check, for the zone
	// apex lookup and for the addresses of the authoritative nameservers.
	// Empty means the system resolvers.
	RecursiveNameservers []string
	// DisableCNAME stops the check from following the challenge record's CNAME.
	DisableCNAME bool
	// DisableAuthoritativeNSPropagation skips the authoritative nameservers.
	DisableAuthoritativeNSPropagation bool
	// DisableRecursiveNSPropagation skips the recursive nameservers.
	DisableRecursiveNSPropagation bool
	// QueryTimeout bounds one exchange. Zero means DefaultQueryTimeout.
	QueryTimeout time.Duration
	// AuthoritativeNSPort is the port used to reach the authoritative
	// nameservers. Empty means 53. For testing purposes only.
	AuthoritativeNSPort string
	// ExtraTime is how long, from the start of the check, it may take the
	// steps that can make it longer than before: the retry and the lookups on
	// the recursive nameservers. Zero means two query timeouts. For testing
	// purposes only.
	ExtraTime time.Duration
}

// Propagated reports whether the expected TXT record is visible. A record that
// has not propagated yet is not an error: the result carries Ready false and a
// Detail the host can show while it keeps polling.
func Propagated(ctx context.Context, opts Options) (protocol.DNS01CheckResult, error) {
	if strings.TrimSpace(opts.FQDN) == "" {
		return protocol.DNS01CheckResult{}, sdk.InvalidConfig("fqdn", "the challenge fqdn is required")
	}
	if opts.Value == "" {
		return protocol.DNS01CheckResult{}, sdk.InvalidConfig("value", "the challenge value is required")
	}

	c := newClient(opts)
	fqdn := dns.Fqdn(strings.TrimSpace(opts.FQDN))
	effective := fqdn

	if !opts.DisableCNAME {
		resolved, err := c.resolveCNAME(ctx, fqdn)
		if err != nil {
			return notReady(effective, fmt.Sprintf("initial recursive nameserver: %v", err)), nil
		}
		effective = resolved
	}

	if !opts.DisableRecursiveNSPropagation {
		if _, err := c.checkNameservers(ctx, effective, c.recursive, false); err != nil {
			return notReady(effective, fmt.Sprintf("recursive nameservers: %v", err)), nil
		}
	}

	if opts.DisableAuthoritativeNSPropagation {
		return protocol.DNS01CheckResult{
			Ready:         true,
			EffectiveFQDN: dns01.UnFqdn(effective),
			Detail:        "the record is visible on the recursive nameservers",
		}, nil
	}

	nameservers, err := c.authoritativeNameservers(ctx, effective)
	if err != nil {
		return notReady(effective, fmt.Sprintf("authoritative nameservers: %v", err)), nil
	}
	notAuthoritative, err := c.checkNameservers(ctx, effective, nameservers, true)
	if err != nil {
		return notReady(effective, fmt.Sprintf("authoritative nameservers: %v%s", err, interceptionHint(notAuthoritative))), nil
	}

	return protocol.DNS01CheckResult{
		Ready:         true,
		EffectiveFQDN: dns01.UnFqdn(effective),
		Detail: fmt.Sprintf("the record is visible on %d authoritative nameserver(s)%s",
			len(nameservers), interceptionHint(notAuthoritative)),
	}, nil
}

// interceptionHint names the nameservers that answered an authoritative query
// without the AA flag. An authoritative nameserver sets the flag on what it
// answers from its own zone, so its absence suggests that something else
// answered: a fake-ip proxy or a transparent DNS redirect hands the query to a
// forwarding resolver. It is a hint for the person reading the detail only.
// The result of the check never depends on the flag, since such a resolver can
// return the right record as well as a stale answer.
func interceptionHint(nameservers []string) string {
	if len(nameservers) == 0 {
		return ""
	}
	return fmt.Sprintf(" (%s answered without AA; a forwarding resolver may have intercepted the query)",
		strings.Join(nameservers, ", "))
}

func notReady(fqdn, detail string) protocol.DNS01CheckResult {
	return protocol.DNS01CheckResult{
		Ready:         false,
		EffectiveFQDN: dns01.UnFqdn(fqdn),
		Detail:        detail,
	}
}

// client holds the resolvers and the miekg/dns clients used for one check.
type client struct {
	recursive []string
	// recursiveConfigured is false when recursive holds the system resolvers
	// because the user configured none.
	recursiveConfigured bool
	value               string
	nsPort              string
	timeout             time.Duration

	udp *dns.Client
	tcp *dns.Client

	// zone resolves the zone apex through lego's exported client.
	zone *dns01.Client

	// lookupIP resolves a nameserver name through the system resolver.
	lookupIP func(ctx context.Context, network, host string) ([]net.IP, error)
	// extraUntil is when the check stops doing what can make it wait longer
	// than one lookup and one query for each nameserver: the lookups on the
	// configured recursive nameservers and the retry. The host gives one check
	// 30 seconds, and a check that runs longer loses its result and its
	// detail. See extraContext.
	extraUntil time.Time
	// lateUntil is when the check ends at the latest once one of those steps
	// waited for a timeout. See lateContext.
	lateUntil time.Time
	// lookupTime is the time the lookups on the configured recursive
	// nameservers took so far in this check. See lateContext.
	lookupTime time.Duration
	// sourceAddr returns the address this host would send a packet to dst
	// from, without sending one. See systemOrder.
	sourceAddr func(dst netip.Addr) (netip.Addr, bool)
	// retried is set once a query to an authoritative nameserver that timed
	// out was sent again. A check retries once, not once per nameserver.
	retried bool
	// answered is the address family that answered the retry after the other
	// one had timed out. The remaining nameservers of this check are asked
	// over it first, since the family that timed out would time out for them
	// as well and the retry is used up. It lasts for this check only.
	answered family
	// noLookups and noAAAA are set once a recursive nameserver left an
	// address lookup, or an AAAA lookup, unanswered. The other nameservers of
	// the zone then go without it, so that a recursive nameserver that is down
	// is waited for once in a check and not once for every one of them.
	noLookups bool
	noAAAA    bool
}

// family is an IP address family. The zero value stands for none.
type family uint8

const (
	noFamily family = iota
	ipv4
	ipv6
)

func familyOf(addr netip.Addr) family {
	if addr.Is4() {
		return ipv4
	}
	return ipv6
}

// other is the family a retry switches to.
func (f family) other() family {
	if f == ipv4 {
		return ipv6
	}
	return ipv4
}

// first compares two addresses so that a stable sort puts the ones of family f
// first and keeps the order within each family.
func (f family) first(a, b netip.Addr) int {
	switch fa, fb := familyOf(a), familyOf(b); {
	case fa == fb:
		return 0
	case fa == f:
		return -1
	default:
		return 1
	}
}

// extraWindow is the part of a check, counted in query timeouts from its
// start, in which it may take the steps extraContext guards. Two leave room
// for one query that times out and its retry.
const extraWindow = 2

// lateMargin is how long after extraUntil a check in which one of the extra
// steps waited for a timeout ends at the latest: half a query timeout. With
// the default query timeout that is 25 seconds from the start, which leaves
// the host's 30 seconds for one call some room.
func lateMargin(timeout time.Duration) time.Duration {
	return timeout / 2
}

func newClient(opts Options) *client {
	timeout := opts.QueryTimeout
	if timeout <= 0 {
		timeout = DefaultQueryTimeout
	}

	nsPort := opts.AuthoritativeNSPort
	if nsPort == "" {
		nsPort = "53"
	}

	recursive := normalizeNameservers(opts.RecursiveNameservers)
	recursiveConfigured := len(recursive) > 0
	if !recursiveConfigured {
		recursive = systemNameservers()
	}

	extraTime := opts.ExtraTime
	if extraTime <= 0 {
		extraTime = extraWindow * timeout
	}
	extraUntil := time.Now().Add(extraTime)

	legoOpts := dns01.NewOptions()
	legoOpts.RecursiveNameservers = recursive
	legoOpts.Timeout = timeout

	return &client{
		recursive:           recursive,
		recursiveConfigured: recursiveConfigured,
		value:               opts.Value,
		nsPort:              nsPort,
		timeout:             timeout,
		udp:                 &dns.Client{Net: "udp", Timeout: timeout},
		tcp:                 &dns.Client{Net: "tcp", Timeout: timeout},
		zone:                dns01.NewClient(legoOpts),
		lookupIP:            net.DefaultResolver.LookupIP,
		extraUntil:          extraUntil,
		lateUntil:           extraUntil.Add(lateMargin(timeout)),
		sourceAddr:          sourceAddr,
	}
}

// extraContext returns the context for a step the check did not take before
// it resolved the nameserver names itself and retried: a lookup on the
// configured recursive nameservers, or the retry. Such a step has to be over
// by extraUntil, and ok is false once that time has passed. An older check
// does one system lookup and one query for each nameserver and fails on the
// first timeout, which is all it ever did before, so these steps make a check
// longer only while it is young.
func (c *client) extraContext(ctx context.Context) (extra context.Context, cancel context.CancelFunc, ok bool) {
	if !time.Now().Before(c.extraUntil) {
		return nil, nil, false
	}
	extra, cancel = context.WithDeadline(ctx, c.extraUntil)
	return extra, cancel, true
}

// lateContext bounds the rest of a check once the retry was taken, or once the
// lookups on the configured recursive nameservers timed out or took a query
// timeout in all: what follows has to be over by lateUntil. Without it a check that waited for the retry could wait
// for one more timeout, on the next nameserver, and run past the 30 seconds
// the host gives it, which loses the detail of that poll. A check that never
// waited for an extra step is not bounded here, so it runs as long as it did
// before. With the default settings the retry is only taken where the query
// that failed the check before timed out, so there this cuts short only checks
// that used to fail.
func (c *client) lateContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if !c.retried && !c.noLookups && !c.noAAAA && c.lookupTime < c.timeout {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, c.lateUntil)
}

// normalizeNameservers makes sure every entry carries a port.
func normalizeNameservers(servers []string) []string {
	var out []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		out = append(out, s)
	}
	return out
}

// systemNameservers reads the resolver configuration, falling back to public
// resolvers the way lego does.
func systemNameservers() []string {
	config, err := dns.ClientConfigFromFile(defaultResolvConf)
	if err == nil && len(config.Servers) > 0 {
		return normalizeNameservers(config.Servers)
	}
	return fallbackNameservers
}

// newQuery builds the question every query of the check sends.
func newQuery(fqdn string, rtype uint16, recursive bool) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, rtype)
	msg.SetEdns0(4096, false)
	msg.RecursionDesired = recursive
	return msg
}

// send sends one query, retrying over TCP when the answer is truncated. When
// the TCP query fails, the truncated answer comes back with its error, so
// that the caller can tell that the nameserver did answer.
func (c *client) send(ctx context.Context, msg *dns.Msg, ns string) (*dns.Msg, error) {
	r, _, err := c.udp.ExchangeContext(ctx, msg, ns)
	if r != nil && r.Truncated {
		full, _, tcpErr := c.tcp.ExchangeContext(ctx, msg, ns)
		if tcpErr != nil {
			return r, tcpErr
		}
		return full, nil
	}
	return r, err
}

// exchange is send with the nameserver named in the error.
func (c *client) exchange(ctx context.Context, msg *dns.Msg, ns string) (*dns.Msg, error) {
	r, err := c.send(ctx, msg, ns)
	if err != nil {
		return r, fmt.Errorf("DNS call to %s failed: %w", ns, err)
	}
	return r, nil
}

// query asks the given nameservers in order and returns the first answer that
// carries records.
func (c *client) query(ctx context.Context, fqdn string, rtype uint16, nameservers []string, recursive bool) (*dns.Msg, error) {
	if len(nameservers) == 0 {
		return nil, errors.New("empty list of nameservers")
	}

	msg := newQuery(fqdn, rtype, recursive)

	var (
		last    *dns.Msg
		lastErr error
		all     error
	)

	for _, ns := range nameservers {
		r, err := c.exchange(ctx, msg.Copy(), ns)
		last, lastErr = r, err
		if err == nil && r != nil && len(r.Answer) > 0 {
			return r, nil
		}
		all = errors.Join(all, err)
	}

	if lastErr != nil {
		return last, all
	}
	return last, nil
}

// resolveCNAME follows the challenge record's CNAME chain on the recursive
// nameservers, mirroring lego's resolveCNAME.
func (c *client) resolveCNAME(ctx context.Context, fqdn string) (string, error) {
	current := fqdn

	for range maxCNAMEDepth {
		r, err := c.query(ctx, current, dns.TypeTXT, c.recursive, true)
		if err != nil {
			return "", err
		}
		if r == nil || r.Rcode != dns.RcodeSuccess {
			return current, nil
		}

		target := extractCNAME(r, current)
		if target == "" || target == current {
			return current, nil
		}
		current = target
	}

	return current, nil
}

func extractCNAME(msg *dns.Msg, name string) string {
	for _, rr := range msg.Answer {
		cn, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		if strings.EqualFold(cn.Hdr.Name, name) {
			return cn.Target
		}
	}
	return ""
}

// authoritativeNameservers returns the nameservers of the zone holding fqdn.
func (c *client) authoritativeNameservers(ctx context.Context, fqdn string) ([]string, error) {
	zone, err := c.zone.FindZoneByFqdn(ctx, fqdn)
	if err != nil {
		return nil, fmt.Errorf("could not find zone: %w", err)
	}

	r, err := c.query(ctx, dns.Fqdn(zone), dns.TypeNS, c.recursive, true)
	if err != nil {
		return nil, fmt.Errorf("NS call failed: %w", err)
	}

	var out []string
	if r != nil {
		for _, rr := range r.Answer {
			if ns, ok := rr.(*dns.NS); ok {
				out = append(out, strings.ToLower(ns.Ns))
			}
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("[zone=%s] could not determine authoritative nameservers", zone)
	}
	return out, nil
}

// checkNameservers requires every given nameserver to answer with the expected
// TXT record. With authoritative set the nameservers are the names of the
// zone's nameservers, asked without recursion; otherwise they are the
// addresses of recursive nameservers. It also returns the authoritative
// nameservers that answered without the AA flag, up to and including the one
// that failed the check.
func (c *client) checkNameservers(ctx context.Context, fqdn string, nameservers []string, authoritative bool) (notAuthoritative []string, err error) {
	if len(nameservers) == 0 {
		return nil, errors.New("empty list of nameservers")
	}

	for _, ns := range nameservers {
		target := ns

		var r *dns.Msg
		if authoritative {
			target = net.JoinHostPort(strings.TrimSuffix(ns, "."), c.nsPort)
			r, err = c.queryAuthoritative(ctx, fqdn, ns)
		} else {
			r, err = c.query(ctx, fqdn, dns.TypeTXT, []string{target}, true)
		}
		if err != nil {
			return notAuthoritative, err
		}
		if r == nil {
			return notAuthoritative, fmt.Errorf("NS %s returned no answer for %s", target, fqdn)
		}
		// Only these two answers tell something: a nameserver that refuses or
		// fails the query does not set the flag either.
		if authoritative && !r.Authoritative && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError) {
			notAuthoritative = append(notAuthoritative, target)
		}
		if r.Rcode != dns.RcodeSuccess {
			return notAuthoritative, fmt.Errorf("NS %s returned %s for %s", target, dns.RcodeToString[r.Rcode], fqdn)
		}

		if !containsTXT(r, c.value) {
			return notAuthoritative, fmt.Errorf("NS %s did not return the expected TXT record for %s", target, fqdn)
		}
	}

	return notAuthoritative, nil
}

// queryAuthoritative asks one authoritative nameserver for the TXT record of
// fqdn. The nameserver is reached by address, in the order nameserverAddrs
// gives, so the first query goes where the dialer sent the only one when it
// was handed the name. An address that cannot be reached at all, such as an
// IPv6 address on a host without an IPv6 route, or that rejects the query with
// a port unreachable error, costs no time and the next one is asked. Anything
// that came back from the nameserver is final, an answer or a reply that
// cannot be used: a truncated answer whose TCP query fails, or one that cannot
// be parsed, fails the query as it did before. When the recursive nameservers gave the addresses and none of them
// can be reached, the system resolver, which resolved the name before, is
// asked for others: on a host behind NAT64 only its answer leads to an
// IPv4-only nameserver.
//
// The first query of a check that times out is sent once more: to an address
// of the other family when the nameserver has one that can be reached, since
// a family that is routed but leads nowhere fails for every address of it,
// then to another address of the same family, then to the same address. An
// answer to the retry is as final as one to a first query. Any other timeout
// fails the query as it did before, so the queries to the authoritative
// nameservers cost a check two timeouts at most, against one before, the
// retry is over by extraUntil and the rest of the check by lateUntil.
func (c *client) queryAuthoritative(ctx context.Context, fqdn, ns string) (*dns.Msg, error) {
	target := net.JoinHostPort(strings.TrimSuffix(ns, "."), c.nsPort)

	queue, onRecursive, err := c.nameserverAddrs(ctx, ns)
	if err != nil {
		return nil, fmt.Errorf("DNS call to %s failed: %w", target, err)
	}

	ctx, cancel := c.lateContext(ctx)
	defer cancel()

	msg := newQuery(fqdn, dns.TypeTXT, false)

	var (
		tried    []netip.Addr
		timedOut netip.Addr
		lastErr  error
	)
	failed := func() (*dns.Msg, error) {
		return nil, fmt.Errorf("DNS call to %s failed: %w", target, lastErr)
	}

	// sendCtx is ctx until a query times out, and the context of the retry
	// from then on.
	sendCtx := ctx

	for {
		for len(queue) > 0 {
			addr := queue[0]
			queue = queue[1:]
			tried = append(tried, addr)

			r, err := c.send(sendCtx, msg.Copy(), net.JoinHostPort(addr.String(), c.nsPort))
			if err == nil {
				if timedOut.IsValid() && familyOf(timedOut) != familyOf(addr) {
					c.answered = familyOf(addr)
				}
				return r, nil
			}
			lastErr = err

			if ctx.Err() != nil || r != nil {
				return failed()
			}
			if !isTimeout(err) {
				if unreachable(err) {
					continue
				}
				return failed()
			}
			if c.retried {
				return failed()
			}

			retryCtx, cancel, ok := c.extraContext(ctx)
			if !ok {
				return failed()
			}
			// Runs once: the next timeout returns above.
			defer cancel()

			c.retried = true
			sendCtx = retryCtx
			timedOut = addr
			// Stable, so the order is kept within a family.
			slices.SortStableFunc(queue, familyOf(addr).other().first)
		}

		if !onRecursive || timedOut.IsValid() {
			break
		}
		onRecursive = false

		queue, err = c.systemAddrs(ctx, ns)
		if err != nil {
			lastErr = fmt.Errorf("%w; system resolver: %w", lastErr, err)
		}
		queue = slices.DeleteFunc(queue, func(addr netip.Addr) bool {
			return slices.Contains(tried, addr)
		})
	}

	// No other address could be reached: the retry goes to the address that
	// timed out.
	if timedOut.IsValid() {
		r, err := c.send(sendCtx, msg.Copy(), net.JoinHostPort(timedOut.String(), c.nsPort))
		if err == nil {
			return r, nil
		}
		lastErr = err
	}

	return failed()
}

// unreachable tells an address the query could not be sent to, or that
// rejected it with an ICMP error, from a reply that could not be read: the
// former are errors of the socket, the latter of miekg/dns (a short or
// malformed message, a mismatched ID).
func unreachable(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

// isTimeout tells a query that got no answer in time from one that failed
// right away.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// nameserverAddrs returns the addresses of an authoritative nameserver in the
// order to ask them.
//
// With configured recursive nameservers the name is resolved on them, the ones
// that already found the zone and its nameservers, so that the check does not
// depend on what the system resolver answers for it; onRecursive tells that
// the addresses come from them. Without configured recursive nameservers, or
// when they have no address for the name, the system resolver is asked, as
// before, and its order is kept: it is the order the dialer went by when it
// was given the name, IPv6 first on a host that has a global IPv6 address.
func (c *client) nameserverAddrs(ctx context.Context, ns string) (addrs []netip.Addr, onRecursive bool, err error) {
	host := strings.TrimSuffix(ns, ".")

	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, false, nil
	}

	if c.recursiveConfigured {
		addrs = c.inOrder(c.lookupOnRecursive(ctx, dns.Fqdn(host)))
	}
	if len(addrs) > 0 {
		return addrs, true, nil
	}

	addrs, err = c.systemAddrs(ctx, ns)
	if err != nil {
		return nil, false, err
	}
	if len(addrs) == 0 {
		return nil, false, fmt.Errorf("no address found for %s", host)
	}
	return addrs, false, nil
}

// systemAddrs resolves a nameserver name through the system resolver, with the
// lookup the dialer did when it was given the name.
func (c *client) systemAddrs(ctx context.Context, ns string) ([]netip.Addr, error) {
	ctx, cancelLate := c.lateContext(ctx)
	defer cancelLate()

	lookupCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	ips, err := c.lookupIP(lookupCtx, "ip", strings.TrimSuffix(ns, "."))
	if err != nil {
		return nil, err
	}

	var addrs []netip.Addr
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return c.inOrder(addrs), nil
}

// inOrder keeps the addresses in the order the resolver gave. Only once the
// retry of this check got its answer from the other address family does that
// family come first, in the resolver's order within each family.
func (c *client) inOrder(addrs []netip.Addr) []netip.Addr {
	if c.answered != noFamily {
		slices.SortStableFunc(addrs, c.answered.first)
	}
	return addrs
}

// lookupOnRecursive asks the recursive nameservers for the A and AAAA records
// of a nameserver name. It takes the first nameserver that returns records,
// going on after one that has none or fails right away, and the AAAA lookup
// goes to the nameserver that had the A records and to no other, since most
// nameserver names have no AAAA record.
//
// Two separate answers have no order of their own: systemOrder puts the
// families in the order the system resolver would.
//
// A recursive nameserver that lets a lookup time out ends the lookups on them
// for this check: the name, and every later one, is left to the system
// resolver, which resolved them all before. An AAAA lookup that times out ends
// the AAAA lookups only. The lookups so cost a check one timeout of each kind
// at most, however many nameservers the zone has, and none after extraUntil:
// from then on the names go to the system resolver as well.
func (c *client) lookupOnRecursive(ctx context.Context, name string) []netip.Addr {
	ctx, cancel, ok := c.extraContext(ctx)
	if !ok {
		return nil
	}
	defer cancel()

	started := time.Now()
	defer func() { c.lookupTime += time.Since(started) }()

	for _, ns := range c.recursive {
		if c.noLookups {
			return nil
		}

		addrs, err := c.lookupAddrs(ctx, name, dns.TypeA, ns)
		if isTimeout(err) {
			c.noLookups = true
			return nil
		}
		if len(addrs) == 0 {
			continue
		}

		if !c.noAAAA {
			v6, err := c.lookupAddrs(ctx, name, dns.TypeAAAA, ns)
			if isTimeout(err) {
				c.noAAAA = true
			}
			addrs = c.systemOrder(v6, addrs)
		}
		return addrs
	}

	// No A record: the nameserver may have IPv6 addresses only.
	for _, ns := range c.recursive {
		if c.noLookups || c.noAAAA {
			return nil
		}

		addrs, err := c.lookupAddrs(ctx, name, dns.TypeAAAA, ns)
		if isTimeout(err) {
			c.noAAAA = true
			return nil
		}
		if len(addrs) > 0 {
			return addrs
		}
	}

	return nil
}

// systemOrder joins the IPv6 and the IPv4 addresses of a name in about the
// order the system resolver gives on this host, so that the first query goes
// to the family it went to when the system resolver resolved the name. Go's
// own resolver, which the static Linux build uses, sorts by RFC 6724, whose
// default policy puts a global IPv6 address first when the host reaches it
// from an IPv6 address of the same scope and label, and IPv4 first when the
// source is a unique local (ULA), link-local, 6to4 or Teredo address. Only the
// first IPv6 address is looked at, and a resolver configured otherwise (glibc's
// gai.conf, macOS) can differ. These are the cases where the order decides
// anything: a family without a route fails right away and the next address is
// asked at no cost.
func (c *client) systemOrder(v6, v4 []netip.Addr) []netip.Addr {
	if len(v6) == 0 || len(v4) == 0 {
		return append(v6, v4...)
	}
	if src, ok := c.sourceAddr(v6[0]); ok && preferIPv6(src, v6[0]) {
		return append(v6, v4...)
	}
	return append(v4, v6...)
}

// preferIPv6 tells whether RFC 6724's default policy puts the IPv6 address
// dst, reached from src, before an IPv4 address: the scopes and the labels of
// src and dst match (rules 2 and 5) and dst has a higher precedence than an
// IPv4 address (rule 6).
func preferIPv6(src, dst netip.Addr) bool {
	if !src.Is6() || src.Is4In6() {
		return false
	}
	srcPolicy, dstPolicy := rfc6724Policy(src), rfc6724Policy(dst)
	return addrScope(src) == addrScope(dst) &&
		srcPolicy.label == dstPolicy.label &&
		dstPolicy.precedence > ipv4Precedence
}

// ipv4Precedence is the precedence of an IPv4 address, ::ffff:0:0/96.
const ipv4Precedence = 35

type policy struct{ precedence, label uint8 }

// rfc6724Policy looks an IPv6 address up in the default policy table of
// RFC 6724 section 2.1.
func rfc6724Policy(addr netip.Addr) policy {
	for _, row := range []struct {
		prefix netip.Prefix
		policy
	}{
		{netip.MustParsePrefix("::1/128"), policy{50, 0}},
		{netip.MustParsePrefix("::ffff:0:0/96"), policy{ipv4Precedence, 4}},
		{netip.MustParsePrefix("2002::/16"), policy{30, 2}},
		{netip.MustParsePrefix("2001::/32"), policy{5, 5}},
		{netip.MustParsePrefix("fc00::/7"), policy{3, 13}},
		{netip.MustParsePrefix("::/96"), policy{1, 3}},
		{netip.MustParsePrefix("fec0::/10"), policy{1, 11}},
		{netip.MustParsePrefix("3ffe::/16"), policy{1, 12}},
	} {
		if row.prefix.Contains(addr) {
			return row.policy
		}
	}
	return policy{40, 1}
}

// addrScope tells loopback, link-local and global addresses apart, which is
// all RFC 6724's rule 2 needs here.
func addrScope(addr netip.Addr) int {
	switch {
	case addr.IsLoopback():
		return 0
	case addr.IsLinkLocalUnicast():
		return 1
	default:
		return 2
	}
}

// sourceAddr asks the kernel which address it would send a packet to dst from.
// Connecting a UDP socket sends nothing. ok is false when the host has no
// route to dst.
func sourceAddr(dst netip.Addr) (netip.Addr, bool) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 53)))
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()

	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	return local.AddrPort().Addr().Unmap(), true
}

// lookupAddrs returns the addresses one recursive nameserver has for a name.
// The error tells that the nameserver did not answer at all.
func (c *client) lookupAddrs(ctx context.Context, name string, rtype uint16, ns string) ([]netip.Addr, error) {
	r, err := c.send(ctx, newQuery(name, rtype, true), ns)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Rcode != dns.RcodeSuccess {
		return nil, nil
	}

	var addrs []netip.Addr
	for _, rr := range r.Answer {
		var ip net.IP
		switch record := rr.(type) {
		case *dns.A:
			ip = record.A
		case *dns.AAAA:
			ip = record.AAAA
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return addrs, nil
}

func containsTXT(msg *dns.Msg, value string) bool {
	for _, rr := range msg.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		if strings.Join(txt.Txt, "") == value {
			return true
		}
	}
	return false
}
