package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/managementnet"
	"golang.org/x/net/idna"
)

// Metadata and reserved private prefixes denied by default unless explicitly
// listed in ARTEX_SCOPE_CIDRS (CONTRACT.md §§1, 5).
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
	"2001::/23",     // IETF Protocol Assignments (Teredo 2001::/32, Benchmarking, ORCHID)
	"2001:db8::/32", // IPv6 documentation (RFC 3849)
	"3fff::/20",     // IPv6 documentation (RFC 9637)
	"2002::/16",     // 6to4 (RFC 3056, embeds arbitrary IPv4)
})

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection per CONTRACT.md §5.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
	// DeniedBy names the block rule that denied the connection, when the
	// decision is a deny caused by one. It lets an operator see which rule
	// fired without re-deriving it from the scope.
	DeniedBy string `json:"denied_by,omitempty"`
}

// ErrEgressQuota marks a connection the task's egress quota refused: the
// destination was in scope, but the task already spent its byte or connection
// budget. The proxy reports it as 429 / SOCKS 0x03, distinct from a scope
// refusal, so a client does not read a spent budget as a missing approval.
var ErrEgressQuota = errors.New("egress quota exceeded")

// EgressLogger writes JSONL connection records to stdout and optionally a per-task file.
type EgressLogger struct {
	mu     sync.Mutex
	stdout io.Writer
	file   *os.File
	taskID string
	// strict makes a failed file write an error instead of a silent drop, and
	// counts every dropped line in lost. The coverage interval (first/last
	// timestamp and line count) is tracked in every mode so a reader can tell
	// how much of a task's window the file actually covers.
	strict bool
	lost   int64
	first  string
	last   string
	written int64
	// spool holds lines the file could not take, newest last, up to spoolMax.
	// A later Log flushes the spool first, so a transient write failure does
	// not lose evidence; a line that cannot be spooled (full) is counted lost.
	spool [][]byte
}

// spoolMax is how many audit lines the spool holds before a further failure is
// a loss. It bounds the memory a stalled file can cost a task.
const spoolMax = 4096

// NewEgressLogger creates a logger writing to stdout (or w) and optionally logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// SetStrict turns strict audit durability on or off. In strict mode a line the
// file cannot take is counted in lost and Log reports it, so a caller that
// refuses work on audit loss can see the count climb. The default is off, which
// keeps the old best-effort behaviour.
func (l *EgressLogger) SetStrict(on bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.strict = on
}

// Lost returns how many lines the file could not take since the logger began.
func (l *EgressLogger) Lost() int64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lost
}

// Strict reports whether strict audit durability is on.
func (l *EgressLogger) Strict() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.strict
}

// Coverage returns the first and last timestamp written and the number of lines
// accepted, so a reader can state the interval the file actually covers rather
// than assuming it spans the whole task.
func (l *EgressLogger) Coverage() (first, last string, n int64) {
	if l == nil {
		return "", "", 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.first, l.last, l.written
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
// In strict mode a line the file cannot take is counted in lost and reported as
// an error; in the default best-effort mode the drop is silent. The coverage
// interval (first/last timestamp, accepted count) advances on every line the
// file accepts, in either mode.
func (l *EgressLogger) Log(e EgressLogEntry) error {
	if l == nil {
		return nil
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		_, _ = l.stdout.Write(raw)
	}
	if l.file != nil {
		// Flush anything a previous failure spooled before this line, so the
		// file stays in order and a transient failure does not lose evidence.
		l.flushSpoolLocked()
		if _, err := l.file.Write(raw); err != nil {
			if len(l.spool) < spoolMax {
				l.spool = append(l.spool, raw)
				return nil
			}
			l.lost++
			if l.strict {
				return err
			}
			return nil
		}
		if l.first == "" {
			l.first = e.TS
		}
		l.last = e.TS
		l.written++
	}
	return nil
}

// flushSpoolLocked writes the spooled lines to the file, keeping the ones it
// cannot take at the head of the spool and counting them in lost. The caller
// holds l.mu.
func (l *EgressLogger) flushSpoolLocked() {
	if l.file == nil || len(l.spool) == 0 {
		return
	}
	kept := l.spool[:0]
	for _, line := range l.spool {
		if _, err := l.file.Write(line); err != nil {
			l.lost++
			kept = append(kept, line)
			continue
		}
		l.written++
	}
	l.spool = kept
}

// Spooled returns how many audit lines are waiting in the spool for the file.
func (l *EgressLogger) Spooled() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.spool)
}

// EgressQuota is the whole-task network budget the egress proxy enforces:
// MaxBytes caps the total bytes every connection of the task may move
// (client-to-target plus target-to-client), MaxConns caps how many connections
// it may open. A zero field is unlimited. The proxy refuses a connection that
// would exceed either with ErrEgressQuota, and logs the refusal as a
// quota_exceeded decision, so an operator can see the budget was spent rather
// than the target denied.
type EgressQuota struct {
	MaxBytes int64
	MaxConns int64
}

// quotaState holds the shared spend counters. A scope reload copies the
// pointer, so the budget follows the task across policy refreshes.
type quotaState struct {
	mu    sync.Mutex
	bytes int64
	conns int64
}

// tryConn reserves one connection against the quota. ok is false when the
// connection limit is already spent.
func (q *quotaState) tryConn(max int64) bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if max > 0 && q.conns >= max {
		return false
	}
	q.conns++
	return true
}

// addBytes records n bytes moved and reports whether the byte budget is now
// spent. The counter keeps counting past the limit so a reader can see the
// overshoot; a refused connection never gets here.
func (q *quotaState) addBytes(n int64) {
	if q == nil || n <= 0 {
		return
	}
	q.mu.Lock()
	q.bytes += n
	q.mu.Unlock()
}

// spent returns the bytes and connections spent so far.
func (q *quotaState) spent() (bytes, conns int64) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes, q.conns
}

// QuotaSpent returns the task's spent byte and connection counters.
func (p *EgressPolicy) QuotaSpent() (bytes, conns int64) {
	if p == nil {
		return 0, 0
	}
	return p.quota.spent()
}

// EgressPolicy enforces per-task domain/CIDR allowlists with DNS pinning.

// egressScopeHint makes sandbox egress denials non-silent regarding target-gate approvals.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

var errManagementNetwork = errors.New("egress denied: protected management network; task scope cannot allow this destination")

type EgressPolicy struct {
	TaskID   string
	Domains  []string
	CIDRs    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *EgressLogger
	// AuditStrict refuses new work while the task's egress log is behind (a
	// line it could not take), so a strict audited task does not run on a
	// window the file does not cover. Off by default (best-effort logging).
	AuditStrict bool
	// ProxyToken, when set, is the task's proxy credential: the worker's
	// proxy URLs carry it as userinfo, and the proxy admits a request only
	// when it presents the same token (HTTP Proxy-Authorization, SOCKS5
	// username/password). It stops another task on a shared or broad network
	// from borrowing this task's proxy attribution. Empty keeps the
	// credential-less behaviour. The runner generates one per task.
	ProxyToken string
	// Quota is the task's whole-task network budget: the total bytes its
	// connections may move and the number of connections it may open. A zero
	// field is unlimited. The counters live behind a pointer so a scope reload
	// (current) keeps spending the same budget instead of resetting it.
	Quota EgressQuota
	quota *quotaState
	// Never lists prefixes denied even when a scope CIDR covers them (the
	// Kubernetes backend passes cluster and metadata ranges here).
	Never []netip.Prefix
	// ADBEndpoints are exact ip:port platform endpoints (a worker-only ADB
	// broker or device). A SOCKS5 CONNECT to one of these exact endpoints is
	// allowed without a task scope CIDR even when the address is private or
	// in Never; block rules still win, and HTTP CONNECT/plain HTTP never
	// take this exception.
	ADBEndpoints []netip.AddrPort
	// ADBSerial is the single device serial the egress proxy's ADB protocol
	// filter exposes for ADBEndpoints. Empty refuses all ADB protocol streams
	// on those endpoints.
	ADBSerial string

	domainSet    map[string]struct{}
	domainSetLen int
	// Reload is panel-owned. The container proxy receives an immutable policy.
	Reload func(context.Context) (*EgressPolicy, error)

	// denyDomains, denyIPs and denyCIDRs are block rules layered over the
	// allowlists: a match denies even when the same host or address is allowed.
	// They can only narrow egress, never widen it.
	denyDomains []DenyRule
	denyIPs     []netip.Addr
	denyCIDRs   []netip.Prefix
}

// IsNeverAllowedIP checks the common runner hard denies without resolving a name.
// Runner-specific networks are checked by the runtime proxy.
func IsNeverAllowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range neverCIDRs {
		if netip.MustParsePrefix(prefix).Contains(addr) {
			return true
		}
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		return isDefaultDeniedAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	return false
}

// HostInScope checks a declaration without DNS. Runtime address checks still apply.
func (p *EgressPolicy) HostInScope(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, hit := p.deniedAddr(addr); hit {
			return false
		}
		// A protected management network is never in scope, even under an exact
		// grant that would otherwise open a runtime-network Never range.
		if managementnet.Contains(addr.Unmap()) {
			return false
		}
		return p.ipInScopeCIDR(addr)
	}
	if _, hit := p.deniedDomain(host); hit {
		return false
	}
	return p.domainAllowed(host)
}

// DenyRule is one block rule carried into the sandbox egress policy. Kinds are
// the db.AssetInterceptRule kinds that can be expressed at the host/IP layer:
// exact_domain, domain_suffix, fuzzy_domain, exact_ip and cidr. URL kinds have
// no L3/L4 equivalent and are not accepted here.
type DenyRule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

// NewEgressPolicy parses comma-separated domain suffixes and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
		quota:  &quotaState{},
	}
	if len(domains) > 0 {
		p.Domains = make([]string, 0, len(domains))
		p.domainSet = make(map[string]struct{}, len(domains))
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			p.Domains = append(p.Domains, d)
			p.domainSet[d] = struct{}{}
		}
	}
	p.domainSetLen = len(p.Domains)
	if len(cidrs) > 0 {
		p.CIDRs = make([]netip.Prefix, 0, len(cidrs))
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.IndexByte(raw, '/') >= 0 {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", raw, err)
			}
			p.CIDRs = append(p.CIDRs, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope IP %q: %w", raw, err)
			}
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// parsedDenyRule is one validated block rule: the normalized kind and pattern
// plus the parsed value for the IP kinds.
type parsedDenyRule struct {
	kind    string
	pattern string
	addr    netip.Addr
	prefix  netip.Prefix
}

// parseDenyRule validates one block rule and returns its normalized form.
// SetDeny and ValidateExecRequest share it, so a request the runner accepts is
// exactly one the policy can build, and vice versa.
func parseDenyRule(r DenyRule) (parsedDenyRule, error) {
	if r.Kind == "" || len(r.Kind) > MaxDenyKindBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule kind must be 1-%d bytes, got %q", MaxDenyKindBytes, r.Kind)
	}
	pat := strings.TrimSpace(r.Pattern)
	if pat == "" {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty pattern", r.Kind)
	}
	if len(pat) > MaxDenyPatternBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern exceeds %d bytes", r.Kind, MaxDenyPatternBytes)
	}
	if strings.ContainsRune(pat, 0) {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern contains a NUL byte", r.Kind)
	}
	switch r.Kind {
	case "exact_domain", "domain_suffix", "fuzzy_domain":
		pat = canonicalDenyDomain(pat, r.Kind)
		if pat == "" {
			return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty domain pattern", r.Kind)
		}
		if err := checkDenyDomainPattern(pat, r.Kind); err != nil {
			return parsedDenyRule{}, err
		}
		return parsedDenyRule{kind: r.Kind, pattern: pat}, nil
	case "exact_ip":
		addr, err := netip.ParseAddr(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny IP %q: %w", pat, err)
		}
		addr = addr.Unmap().WithZone("")
		return parsedDenyRule{kind: r.Kind, pattern: addr.String(), addr: addr}, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny CIDR %q: %w", pat, err)
		}
		pfx = unmapDenyPrefix(pfx).Masked()
		return parsedDenyRule{kind: r.Kind, pattern: pfx.String(), prefix: pfx}, nil
	default:
		return parsedDenyRule{}, fmt.Errorf("unsupported deny rule kind %q", r.Kind)
	}
}

// checkDenyDomainPattern rejects a host pattern that can never match a name: a
// block rule is a host or a host fragment, not a URL, a glob or a host:port.
func checkDenyDomainPattern(pat, kind string) error {
	for _, c := range pat {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		case c > 0x7f: // Unicode input IDNA folded, or a fuzzy fragment
		default:
			return fmt.Errorf("deny rule %q pattern %q contains %q, which cannot appear in a host name", kind, pat, c)
		}
	}
	return nil
}

// unmapDenyPrefix rewrites an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n) to the
// IPv4 prefix it covers. deniedAddr compares against unmapped addresses, so a
// mapped prefix would otherwise never match anything. A prefix that starts
// above the mapped range (bits < 96) keeps its form: it covers IPv6 space that
// the mapped addresses do not.
func unmapDenyPrefix(pfx netip.Prefix) netip.Prefix {
	addr := pfx.Addr()
	if addr.Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), pfx.Bits()-96)
	}
	return pfx
}

// SetDeny parses and stores block rules on top of the allowlists. An unknown
// kind or an invalid pattern is an error: callers must fail closed rather than
// silently drop a rule. The new set replaces the old one only after every rule
// validates, so a bad rule cannot leave the policy half-applied.
func (p *EgressPolicy) SetDeny(rules []DenyRule) error {
	domains := make([]DenyRule, 0, len(rules))
	var ips []netip.Addr
	var cidrs []netip.Prefix
	for _, r := range rules {
		parsed, err := parseDenyRule(r)
		if err != nil {
			return err
		}
		switch parsed.kind {
		case "exact_ip":
			ips = append(ips, parsed.addr)
		case "cidr":
			cidrs = append(cidrs, parsed.prefix)
		default:
			domains = append(domains, DenyRule{Kind: parsed.kind, Pattern: parsed.pattern})
		}
	}
	p.denyDomains = domains
	p.denyIPs = ips
	p.denyCIDRs = cidrs
	return nil
}

// canonicalDenyDomain normalizes one side of a domain comparison the same way
// db.CanonicalInterceptDomain does: trim, lower-case, drop one trailing dot,
// and map to IDNA ASCII. A fuzzy pattern IDNA cannot map is compared as written,
// matching the intercept layer. For a suffix rule one leading "*." or "." is
// dropped first.
func canonicalDenyDomain(pattern, kind string) string {
	d := strings.ToLower(strings.TrimSpace(pattern))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return strings.TrimSuffix(strings.ToLower(ascii), ".")
	}
	return d
}

// deniedDomain returns the first block rule matching a host name.
func (p *EgressPolicy) deniedDomain(host string) (DenyRule, bool) {
	h := canonicalDenyDomain(host, "exact_domain")
	if h == "" {
		return DenyRule{}, false
	}
	for _, r := range p.denyDomains {
		switch r.Kind {
		case "exact_domain":
			if h == r.Pattern {
				return r, true
			}
		case "domain_suffix":
			if h == r.Pattern || strings.HasSuffix(h, "."+r.Pattern) {
				return r, true
			}
		case "fuzzy_domain":
			if strings.Contains(h, r.Pattern) {
				return r, true
			}
		}
	}
	return DenyRule{}, false
}

// deniedAddr returns the first block rule matching an address. A NAT64 address
// (64:ff9b::a.b.c.d) is also matched through the IPv4 address it carries: a
// NAT64 gateway reaches that host, so a rule written as an IPv4 literal or CIDR
// must still win. The reverse does not hold — an IPv4 target is not reachable
// through the NAT64 prefix — so only the mapped form is decoded.
func (p *EgressPolicy) deniedAddr(addr netip.Addr) (DenyRule, bool) {
	addr = addr.Unmap().WithZone("")
	if r, hit := p.deniedAddrExact(addr); hit {
		return r, true
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if r, hit := p.deniedAddrExact(netip.AddrFrom4([4]byte(b[12:]))); hit {
			return r, true
		}
	}
	return DenyRule{}, false
}

func (p *EgressPolicy) deniedAddrExact(addr netip.Addr) (DenyRule, bool) {
	for _, blocked := range p.denyIPs {
		if blocked == addr {
			return DenyRule{Kind: "exact_ip", Pattern: blocked.String()}, true
		}
	}
	for _, pfx := range p.denyCIDRs {
		if pfx.Contains(addr) {
			return DenyRule{Kind: "cidr", Pattern: pfx.String()}, true
		}
	}
	return DenyRule{}, false
}

func denyReason(r DenyRule) string {
	return fmt.Sprintf("blocked by %s rule %q", r.Kind, r.Pattern)
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if p.domainSet != nil && len(p.Domains) == p.domainSetLen {
		for rem := h; ; {
			if _, ok := p.domainSet[rem]; ok {
				return true
			}
			dot := strings.IndexByte(rem, '.')
			if dot < 0 || dot+1 >= len(rem) {
				return false
			}
			rem = rem[dot+1:]
		}
	}
	for _, suffix := range p.Domains {
		if h == suffix || (len(h) > len(suffix) && h[len(h)-len(suffix)-1] == '.' && strings.HasSuffix(h, suffix)) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether host is in scope and not covered by a block
// rule, the check ResolveAndCheck makes on a name before it resolves it. A
// block rule wins over the allowlist here as everywhere else: enrich calls this
// before it emits a panel-side DNS query, so it must not look up a blocked name.
// It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool {
	current, err := p.current(context.Background())
	if err != nil {
		return false
	}
	if _, hit := current.deniedDomain(host); hit {
		return false
	}
	return current.domainAllowed(host)
}

// Refresh only scope; preserve caller-owned transport and hard-deny constraints.
func (p *EgressPolicy) current(ctx context.Context) (*EgressPolicy, error) {
	if p.Reload == nil {
		return p, nil
	}
	fresh, err := p.Reload(ctx)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("egress policy refresh returned no policy")
	}
	current := *fresh
	current.Reload = nil
	current.Never = append(append([]netip.Prefix{}, fresh.Never...), p.Never...)
	current.ADBEndpoints = append(append([]netip.AddrPort{}, fresh.ADBEndpoints...), p.ADBEndpoints...)
	if current.ADBSerial == "" {
		current.ADBSerial = p.ADBSerial
	}
	if p.Resolver != nil {
		current.Resolver = p.Resolver
	}
	if p.Dialer != nil {
		current.Dialer = p.Dialer
	}
	if p.Logger != nil {
		current.Logger = p.Logger
	}
	if current.ProxyToken == "" {
		current.ProxyToken = p.ProxyToken
	}
	// The quota budget follows the task across reloads: the refreshed policy
	// carries no spend of its own, so keep the shared counters and the limits.
	current.quota = p.quota
	if current.Quota == (EgressQuota{}) {
		current.Quota = p.Quota
	}
	return &current, nil
}

// ReserveConn admits one connection against the task's egress quota. It
// returns ErrEgressQuota (and logs a quota_exceeded decision) when the byte
// budget is already spent or the connection limit is reached; a nil quota
// admits everything. Call it after the scope check and before dialling.
func (p *EgressPolicy) ReserveConn(host string, port int, protocol string) error {
	if p == nil || p.quota == nil {
		return nil
	}
	if p.Quota.MaxBytes > 0 {
		if b, _ := p.quota.spent(); b >= p.Quota.MaxBytes {
			p.logDecision(host, port, "", protocol, "quota_exceeded", 0)
			return fmt.Errorf("%w: task byte budget %d spent", ErrEgressQuota, p.Quota.MaxBytes)
		}
	}
	if !p.quota.tryConn(p.Quota.MaxConns) {
		p.logDecision(host, port, "", protocol, "quota_exceeded", 0)
		return fmt.Errorf("%w: task connection limit %d reached", ErrEgressQuota, p.Quota.MaxConns)
	}
	return nil
}

// ChargeBytes records n bytes a connection moved against the task's byte
// budget. The counter keeps counting past the limit so the overshoot stays
// visible; only new connections are refused.
func (p *EgressPolicy) ChargeBytes(n int64) {
	if p == nil {
		return
	}
	p.quota.addBytes(n)
}

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	// Apply to panel tools too, without a runner-supplied Never list. Scope and
	// service-specific endpoint allowances cannot open management networks.
	if managementnet.Contains(addr) {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range p.Never {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// exactScopeGrant reports whether a scope entry names addr exactly: a /32 (or
// /128) scope CIDR, or a bare scope IP. An exact grant is the operator's
// explicit decision about that one address, so it opens a runtime-network
// Never range (a task or egress network subnet, a bridge gateway) that would
// otherwise deny it. It never opens the hard denies: loopback, link-local,
// unspecified, multicast, the NAT64/6to4 forms of a denied IPv4 address, and
// the protected management networks stay closed whatever the scope says. A
// private range is not a hard deny: a wide scope opens it today, so an exact
// grant inside it opens the address too.
func (p *EgressPolicy) exactScopeGrant(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || nat64WKP.Contains(addr) {
		return false
	}
	switch {
	case addr.Is4():
		b := addr.As4()
		if b[0] == 0 || b[0] >= 224 { // 0.0.0.0/8 unspecified, 224.0.0.0/4 multicast, 240.0.0.0/4 reserved
			return false
		}
		if b[0] == 127 { // loopback
			return false
		}
		if b[0] == 169 && b[1] == 254 { // link-local
			return false
		}
	case addr.Is6():
		if !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return false
		}
		if b := addr.As16(); b[0] == 0xfc || b[0] == 0xfd { // unique-local fc00::/7
			return false
		}
	}
	for _, pfx := range p.CIDRs {
		if pfx.Bits() >= addr.BitLen() && pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ipInScopeCIDR reports whether a scope CIDR opens addr. A NAT64 gateway
// connects 64:ff9b::a.b.c.d (nat64WKP) to a.b.c.d, so no scope opens such an
// address when a.b.c.d is in Never or default-denied. RFC 6052 does not allow
// that prefix for non-global IPv4, and the Kubernetes backend's never-list
// holds the same forms.
func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	addr = addr.Unmap()
	if p.inNever(addr) {
		// An exact /32 (or /128) scope grant is the operator's explicit decision
		// about that address and opens a runtime-network Never range; the hard
		// denies (management networks, loopback, link-local, metadata, NAT64
		// forms) stay closed.
		return p.exactScopeGrant(addr)
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if v4 := netip.AddrFrom4([4]byte(b[12:])); p.inNever(v4) || isDefaultDeniedAddr(v4) {
			return false
		}
	}
	for _, pfx := range p.CIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	// Only allow public global unicast IPv6 (2000::/3) minus special-use/transition
	// prefixes in defaultDeniedPrefixes; everything else requires ARTEX_SCOPE_CIDRS.
	if addr.Is6() {
		if !ipv6GlobalUnicast.Contains(addr) {
			return true
		}
		for _, pfx := range defaultDeniedPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !addr.Is4() {
		return true
	}
	b := addr.As4()
	switch b[0] {
	case 0, 10, 127:
		return true // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
	case 100:
		return (b[1] >= 64 && b[1] <= 127) || (b[1] == 100 && b[2] == 100 && b[3] == 200) // 100.64.0.0/10, 100.100.100.200/32
	case 168:
		return b[1] == 63 && b[2] == 129 && b[3] == 16 // 168.63.129.16/32
	case 169:
		return b[1] == 254 // 169.254.0.0/16
	case 172:
		return b[1] >= 16 && b[1] <= 31 // 172.16.0.0/12
	case 192:
		return b[1] == 168 // 192.168.0.0/16
	default:
		return b[0] >= 224 // 224.0.0.0/4, 240.0.0.0/4
	}
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

// ErrEgressDNS marks an in-scope host whose name did not resolve to any
// address: the policy allowed it, but there is nothing to connect to. It is not
// a scope refusal, and the proxy reports it as such (decision resolve_failed, HTTP
// 502, SOCKS host unreachable), so an agent does not mistake a host without a
// public address for one waiting on operator approval, or the reverse.
var ErrEgressDNS = errors.New("dns lookup failed")

// ErrEgressUpstream marks an allowed, resolved destination the proxy could not
// connect to (refused, timed out, unreachable).
var ErrEgressUpstream = errors.New("upstream connection failed")

// Egress audit decisions besides allow and deny.
const (
	EgressDecisionResolveFailed = "resolve_failed"
	EgressDecisionError         = "error"
)

func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	if fn, ok := ctx.Value(resolverCtxKey{}).(func(ctx context.Context, host string) ([]netip.Addr, error)); ok && fn != nil {
		return fn(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// ResolveAndCheck validates host against the allowlist, resolves DNS once if host is
// a domain name, checks every resolved IP against default-deny/private/metadata/non-public
// rules, and returns the pinned IP address to dial directly (zero rebinding window).
// On dual-stack hosts it prefers an allowed IPv4 address over IPv6.
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.ResolveAndCheck(ctx, host)
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, errors.New("egress denied: empty host")
	}

	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ARTEX_SCOPE_CIDRS.
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if managementnet.Contains(addr) {
			return addr, errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return addr, fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
		}
		if !p.ipInScopeCIDR(addr) {
			return addr, fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
		}
		return addr, nil
	}

	// Domain target: a block rule wins over any allowlist entry.
	if r, hit := p.deniedDomain(h); hit {
		return netip.Addr{}, fmt.Errorf("egress denied: domain %q is %s", h, denyReason(r))
	}
	if !p.domainAllowed(h) {
		return netip.Addr{}, fmt.Errorf("egress denied: domain %q is not in task scope%s", h, egressScopeHint)
	}

	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return netip.Addr{}, fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", h, ErrEgressDNS, err)
	}
	// Any resolved address covered by a block rule denies the whole name, the
	// same order the target gate applies to a resolved target.
	for _, addr := range addrs {
		if r, hit := p.deniedAddr(addr.Unmap()); hit {
			return addr.Unmap(), fmt.Errorf("egress denied: %q resolves to %s, %s", h, addr.Unmap(), denyReason(r))
		}
	}

	// Prefer an allowed IPv4 address over IPv6 so dual-stack domains work on
	// IPv4-only Docker/Kubernetes egress networks where DialPinned dials once.
	var fallbackV6 netip.Addr
	managementBlocked := false
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			managementBlocked = true
			continue
		}
		allowed := (rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)) || (!isDefaultDeniedAddr(rawAddr) && !p.inNever(addr))
		if !allowed {
			continue
		}
		if addr.Is4() {
			return addr, nil
		}
		if !fallbackV6.IsValid() {
			fallbackV6 = addr
		}
	}
	if fallbackV6.IsValid() {
		return fallbackV6, nil
	}
	if managementBlocked {
		return netip.Addr{}, errManagementNetwork
	}
	return addrs[0].Unmap(), fmt.Errorf("egress denied: %q resolved only to disallowed/private/non-public address %s", h, addrs[0].Unmap())
}

// Check enforces the policy on host:port without dialling: it logs a denial or
// resolve failure as DialPinned does and returns the address DialPinned would dial.
func (p *EgressPolicy) Check(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.checkTarget(ctx, host, port, protocol)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		decision := "deny"
		if errors.Is(err, ErrEgressDNS) {
			decision = EgressDecisionResolveFailed
		}
		p.logDecision(host, port, ipStr, protocol, decision, 0, p.denyRuleFor(host))
		return addr, err
	}
	return addr, nil
}

// denyRuleFor names the block rule that denied a host, for the audit log's
// denied_by field. It re-checks only the cheap host-layer rules (no DNS), so a
// scope refusal (no matching rule) returns "".
func (p *EgressPolicy) denyRuleFor(host string) string {
	if r, hit := p.deniedDomain(host); hit {
		return denyReason(r)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if r, hit := p.deniedAddr(addr); hit {
			return denyReason(r)
		}
	}
	return ""
}

// checkTarget adds the SOCKS5-only exact ADB endpoint allowance in front of
// ResolveAndCheck. Only a literal IP destination over SOCKS5 that matches a
// configured ip:port is exempted from the scope CIDR and never-list checks;
// block rules still win, and HTTP CONNECT/plain HTTP never take this path.
func (p *EgressPolicy) checkTarget(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.checkTarget(ctx, host, port, protocol)
	}
	if strings.HasSuffix(protocol, "socks5") {
		h := strings.TrimSpace(host)
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if rawAddr, err := netip.ParseAddr(h); err == nil && rawAddr.Zone() == "" {
			addr := rawAddr.Unmap()
			if managementnet.Contains(addr) {
				return addr, errManagementNetwork
			}
			if r, hit := p.deniedAddr(addr); hit {
				return addr, fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
			}
			if p.IsADBEndpoint(addr, port) {
				if !ValidADBSerial(p.ADBSerial) {
					return addr, errors.New("egress denied: ARTEX_ADB_SERIAL is not configured for this task")
				}
				return addr, nil
			}
		}
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err == nil && strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) && !ValidADBSerial(p.ADBSerial) {
		return addr, errors.New("egress denied: ARTEX_ADB_SERIAL is not configured for this task")
	}
	return addr, err
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	addr, err := p.Check(ctx, host, port, protocol)
	if err != nil {
		return nil, addr, err
	}
	conn, err := p.dialPinnedAddr(ctx, host, port, addr, protocol)
	if err != nil {
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) dialPinnedAddr(ctx context.Context, host string, port int, addr netip.Addr, protocol string) (net.Conn, error) {
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		p.logDecision(host, port, addr.String(), protocol, EgressDecisionError, 0)
		return nil, fmt.Errorf("egress: %w to %s: %w", ErrEgressUpstream, target, err)
	}
	return conn, nil
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64, deniedBy ...string) {
	if p.Logger == nil {
		return
	}
	e := EgressLogEntry{
		TaskID:     p.TaskID,
		Host:       host,
		Port:       port,
		ResolvedIP: ip,
		Protocol:   protocol,
		Decision:   decision,
		Bytes:      n,
	}
	if len(deniedBy) > 0 {
		e.DeniedBy = deniedBy[0]
	}
	p.Logger.Log(e)
}

// AuditLost returns how many audit lines the task's egress log could not take.
// A caller running a strict audited profile refuses new work once this is
// non-zero and growing, because the file no longer covers the task's window.
func (p *EgressPolicy) AuditLost() int64 {
	if p == nil || p.Logger == nil {
		return 0
	}
	return p.Logger.Lost()
}

// AuditBehind reports whether a strict audited policy must refuse new work:
// AuditStrict is on and the log has at least one line it could not take or is
// still holding in the spool, so the file does not yet cover the task's window.
func (p *EgressPolicy) AuditBehind() bool {
	if p == nil || !p.AuditStrict {
		return false
	}
	return p.AuditLost() > 0 || p.Logger.Spooled() > 0
}

// AuditCoverage returns the first and last timestamp the task's egress log
// accepted and how many lines it took, the interval the file actually covers.
func (p *EgressPolicy) AuditCoverage() (first, last string, n int64) {
	if p == nil || p.Logger == nil {
		return "", "", 0
	}
	return p.Logger.Coverage()
}

// CheckURL validates a navigation/fetch URL against the task scope allowlist.
// Only http/https/ws/wss schemes are permitted. Literal IPs must match
// ScopeCIDRs (blocking IMDS, loopback, RFC1918, and arbitrary non-scope IPs).
// Domains must match ScopeDomains and must resolve, and every resolved address
// must be allowed: a lookup error or an empty answer is a denial, and so is a
// name answering a public address next to a private/IMDS/non-public one. CheckURL
// pins nothing, and the connection may be made by someone else (a proxy, the
// browser) that picks any of the answers.
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURL(ctx, rawURL)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("egress denied: empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress denied: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("egress denied: scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("egress denied: URL %q has no host", rawURL)
	}
	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ScopeCIDRs.
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if managementnet.Contains(addr) {
			return errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return fmt.Errorf("egress denied: IP %s is %s", addr, denyReason(r))
		}
		if !p.ipInScopeCIDR(addr) {
			return fmt.Errorf("egress denied: IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
		}
		return nil
	}
	if r, hit := p.deniedDomain(host); hit {
		return fmt.Errorf("egress denied: domain %q is %s", host, denyReason(r))
	}
	if !p.domainAllowed(host) {
		return fmt.Errorf("egress denied: domain %q is not in task scope%s", host, egressScopeHint)
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return fmt.Errorf("egress denied: dns lookup failed for %q: %v", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("egress denied: dns lookup for %q returned no addresses", host)
	}
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			return errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return fmt.Errorf("egress denied: %q resolves to %s, %s", host, addr, denyReason(r))
		}
		allowedByScope := rawAddr.Zone() == "" && p.ipInScopeCIDR(addr)
		if !allowedByScope && (isDefaultDeniedAddr(rawAddr) || p.inNever(addr)) {
			return fmt.Errorf("egress denied: %q resolved to disallowed/private/non-public address %s", host, addr)
		}
	}
	return nil
}
