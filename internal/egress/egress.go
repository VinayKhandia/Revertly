package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/your-org/revertly/internal/ledger"
)

// Ledger records tamper-evident egress proxy allow/deny entries and CLI grant decisions.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// Resolver performs DNS hostname lookups (defaults to net.DefaultResolver).
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Config configures an egress forward/CONNECT proxy instance.
type Config struct {
	RunID               string
	Allowlist           []string
	DynamicAllowlist    func(ctx context.Context, runID string) ([]string, error)
	Ledger              Ledger
	Resolver            Resolver
	DialContext         func(ctx context.Context, network, addr string) (net.Conn, error)
	AllowedConnectPorts []int
}

// Proxy is a fail-closed HTTP forward and CONNECT proxy enforcing domain allowlists,
// SSRF IP/range blocks, single-shot DNS resolution (anti-rebinding), and redirect checks.
type Proxy struct {
	cfg           Config
	staticAllowed []string
	connectPorts  map[int]bool
	resolver      Resolver
	dialFn        func(ctx context.Context, network, addr string) (net.Conn, error)
}

var blockedCIDRs = mustParseCIDRs([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"100::/64",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParseCIDRs(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// NewProxy constructs a fail-closed egress Proxy with default empty allowlist.
func NewProxy(cfg Config) (*Proxy, error) {
	if cfg.Ledger == nil {
		return nil, errors.New("ledger is required for egress proxy audit logging")
	}
	sanitized := make([]string, 0, len(cfg.Allowlist))
	for _, pat := range cfg.Allowlist {
		norm, err := ValidateDomainPattern(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist pattern %q: %w", pat, err)
		}
		sanitized = append(sanitized, norm)
	}
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		dialFn = d.DialContext
	}
	ports := make(map[int]bool)
	if len(cfg.AllowedConnectPorts) == 0 {
		ports[443] = true
	} else {
		for _, p := range cfg.AllowedConnectPorts {
			if p > 0 && p <= 65535 {
				ports[p] = true
			}
		}
	}
	return &Proxy{
		cfg:           cfg,
		staticAllowed: sanitized,
		connectPorts:  ports,
		resolver:      res,
		dialFn:        dialFn,
	}, nil
}

// Start binds an HTTP proxy server on addr (e.g. "0.0.0.0:0" or "127.0.0.1:0") and returns
// its actual bound address and a graceful shutdown function.
func (p *Proxy) Start(addr string) (listenAddr string, shutdown func(context.Context) error, err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("listen egress proxy on %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), srv.Shutdown, nil
}

// ValidateDomainPattern validates and normalizes an exact domain or *.suffix wildcard pattern.
// It rejects empty values, IP literals, ports, paths, bare *, single-label TLD wildcards (*.com),
// and reserved local/internal domains.
func ValidateDomainPattern(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if s == "" {
		return "", errors.New("domain pattern must not be empty")
	}
	if strings.ContainsAny(s, " \t\r\n/:@#?") {
		return "", fmt.Errorf("domain pattern %q contains forbidden characters", raw)
	}
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("IP literals (%q) are forbidden in domain allowlist", raw)
	}

	if strings.HasPrefix(s, "*.") {
		rest := strings.TrimPrefix(s, "*.")
		if strings.Contains(rest, "*") {
			return "", fmt.Errorf("invalid multiple wildcards in %q", raw)
		}
		if err := validateHostnameSyntax(rest); err != nil {
			return "", err
		}
		if strings.Count(rest, ".") < 1 {
			return "", fmt.Errorf("single-label wildcard %q is too broad; require at least two labels (e.g. *.example.com)", raw)
		}
		return "*." + rest, nil
	}
	if strings.Contains(s, "*") {
		return "", fmt.Errorf("wildcard only supported as *.suffix prefix in %q", raw)
	}
	if err := validateHostnameSyntax(s); err != nil {
		return "", err
	}
	return s, nil
}

func validateHostnameSyntax(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("invalid hostname length %q", host)
	}
	if isForbiddenHostname(host) {
		return fmt.Errorf("forbidden host %q", host)
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("invalid label in hostname %q", host)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("hostname label cannot start or end with hyphen in %q", host)
		}
		for _, ch := range lbl {
			isAlpha := ch >= 'a' && ch <= 'z'
			isDigit := ch >= '0' && ch <= '9'
			if !isAlpha && !isDigit && ch != '-' && ch != '_' {
				return fmt.Errorf("invalid character %q in hostname %q", ch, host)
			}
		}
	}
	return nil
}

// MatchDomain reports whether host matches pattern (exact domain or *.suffix).
func MatchDomain(pattern, host string) bool {
	pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	h := normalizeHost(host)
	if pat == "" || h == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".example.com"
		return strings.HasSuffix(h, suffix) && len(h) > len(suffix)
	}
	return h == pat
}

// IsPublicIP reports whether addr is a globally routable public IP address.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || !addr.IsGlobalUnicast() {
		return false
	}
	for _, pfx := range blockedCIDRs {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

// ServeHTTP handles both forward HTTP requests and HTTPS CONNECT tunnels fail-closed.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	p.serveForwardHTTP(w, r)
}

func (p *Proxy) serveForwardHTTP(w http.ResponseWriter, r *http.Request) {
	scheme := strings.ToLower(strings.TrimSpace(r.URL.Scheme))
	rawHost := r.URL.Host
	if rawHost == "" {
		rawHost = r.Host
	}
	if scheme != "http" {
		p.denyRequest(w, r.Context(), normalizeHost(rawHost), r.Method, "unsupported or missing proxy scheme")
		return
	}

	host, port, err := parseHostPort(rawHost, "80")
	if err != nil {
		p.denyRequest(w, r.Context(), normalizeHost(rawHost), r.Method, err.Error())
		return
	}

	resolvedIP, reason, ok := p.authorizeAndResolve(r.Context(), host)
	if !ok {
		p.denyRequest(w, r.Context(), host, r.Method, reason)
		return
	}

	targetURL := cloneURL(r.URL)
	targetURL.Scheme = "http"
	targetURL.Host = rawHost

	var reqBytes atomic.Int64
	var body io.ReadCloser
	if r.Body != nil {
		body = &countingReadCloser{rc: r.Body, count: &reqBytes}
	}
	// #nosec G704 -- targetURL scheme, domain allowlist, and single-resolved public IP were validated in authorizeAndResolve
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), body)
	if err != nil {
		p.denyRequest(w, r.Context(), host, r.Method, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	copyHeaders(outReq.Header, r.Header)
	stripProxyHeaders(outReq.Header)
	outReq.Host = rawHost

	pinnedAddr := net.JoinHostPort(resolvedIP.String(), port)
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if !IsPublicIP(resolvedIP) {
				return nil, fmt.Errorf("refusing non-public resolved IP %s", resolvedIP)
			}
			return p.dialFn(ctx, network, pinnedAddr)
		},
	}

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.logEgressLedger(r.Context(), host, r.Method, reqBytes.Load(), "deny", fmt.Sprintf("upstream error: %v", err))
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			if redirHost, redirReason, ok := p.checkRedirectTarget(r.Context(), targetURL, loc); !ok {
				p.logEgressLedger(r.Context(), redirHost, r.Method, reqBytes.Load(), "deny", "redirect blocked: "+redirReason)
				http.Error(w, "egress blocked redirect target: "+redirReason, http.StatusForbidden)
				return
			}
		}
	}

	copyHeaders(w.Header(), resp.Header)
	stripProxyHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	respBytes, _ := io.Copy(w, resp.Body)

	totalBytes := reqBytes.Load() + respBytes
	p.logEgressLedger(r.Context(), host, r.Method, totalBytes, "allow", fmt.Sprintf("http %d", resp.StatusCode))
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, portStr, err := parseHostPort(r.Host, "443")
	if err != nil {
		p.denyRequest(w, r.Context(), normalizeHost(r.Host), http.MethodConnect, err.Error())
		return
	}
	portNum, convErr := strconv.Atoi(portStr)
	if convErr != nil || !p.connectPorts[portNum] {
		p.denyRequest(w, r.Context(), host, http.MethodConnect, fmt.Sprintf("CONNECT port %s not permitted", portStr))
		return
	}

	resolvedIP, reason, ok := p.authorizeAndResolve(r.Context(), host)
	if !ok {
		p.denyRequest(w, r.Context(), host, http.MethodConnect, reason)
		return
	}

	if !IsPublicIP(resolvedIP) {
		p.denyRequest(w, r.Context(), host, http.MethodConnect, "refusing non-public IP")
		return
	}

	upstreamConn, err := p.dialFn(r.Context(), "tcp", net.JoinHostPort(resolvedIP.String(), portStr))
	if err != nil {
		p.logEgressLedger(r.Context(), host, http.MethodConnect, 0, "deny", fmt.Sprintf("connect dial error: %v", err))
		http.Error(w, "tunnel dial failed", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	_, err = clientRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err == nil {
		err = clientRW.Flush()
	}
	if err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	var upBytes, downBytes atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstreamConn, clientConn)
		upBytes.Store(n)
		_ = closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, upstreamConn)
		downBytes.Store(n)
		_ = closeWrite(clientConn)
	}()
	wg.Wait()

	_ = clientConn.Close()
	_ = upstreamConn.Close()

	p.logEgressLedger(r.Context(), host, http.MethodConnect, upBytes.Load()+downBytes.Load(), "allow", "connect tunnel closed")
}

func (p *Proxy) checkRedirectTarget(ctx context.Context, baseURL *url.URL, location string) (redirHost string, reason string, ok bool) {
	u, err := baseURL.Parse(location)
	if err != nil {
		return "", fmt.Sprintf("invalid redirect location %q", location), false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return normalizeHost(u.Hostname()), fmt.Sprintf("redirect scheme %q forbidden", u.Scheme), false
	}
	host := normalizeHost(u.Hostname())
	_, reason, ok = p.authorizeAndResolve(ctx, host)
	return host, reason, ok
}

func (p *Proxy) authorizeAndResolve(ctx context.Context, host string) (netip.Addr, string, bool) {
	if isForbiddenHostname(host) {
		return netip.Addr{}, "ip literal or reserved local hostname forbidden", false
	}
	if !p.isAllowed(ctx, host) {
		return netip.Addr{}, "domain not in allowlist", false
	}

	// Single DNS lookup prevents TOCTOU DNS rebinding between check and dial.
	ips, err := p.resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Sprintf("dns lookup failed: %v", err), false
	}

	var chosen netip.Addr
	for _, rawIP := range ips {
		addr, ok := netip.AddrFromSlice(rawIP.IP)
		if !ok {
			return netip.Addr{}, "invalid resolved IP address", false
		}
		addr = addr.Unmap()
		if !IsPublicIP(addr) {
			return netip.Addr{}, fmt.Sprintf("resolved non-public IP %s (SSRF/rebinding blocked)", addr), false
		}
		if !chosen.IsValid() {
			chosen = addr
		}
	}
	return chosen, "", true
}

func (p *Proxy) isAllowed(ctx context.Context, host string) bool {
	for _, pat := range p.staticAllowed {
		if MatchDomain(pat, host) {
			return true
		}
	}
	if p.cfg.DynamicAllowlist != nil {
		dyn, err := p.cfg.DynamicAllowlist(ctx, p.cfg.RunID)
		if err == nil {
			for _, pat := range dyn {
				if MatchDomain(pat, host) {
					return true
				}
			}
		}
	}
	return false
}

func (p *Proxy) denyRequest(w http.ResponseWriter, ctx context.Context, domain, method, reason string) {
	p.logEgressLedger(ctx, domain, method, 0, "deny", reason)
	http.Error(w, "egress denied: "+reason, http.StatusForbidden)
}

type egressLedgerPayload struct {
	RunID    string `json:"run_id,omitempty"`
	Domain   string `json:"domain"`
	Method   string `json:"method"`
	Bytes    int64  `json:"bytes"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func (p *Proxy) logEgressLedger(ctx context.Context, domain, method string, byteCount int64, decision, reason string) {
	raw, _ := json.Marshal(egressLedgerPayload{
		RunID:    p.cfg.RunID,
		Domain:   domain,
		Method:   method,
		Bytes:    byteCount,
		Decision: decision,
		Reason:   reason,
	})
	_, _ = p.cfg.Ledger.AppendEvent(ctx, "egress", "egress.proxy", decision, reason, string(raw))
}

func parseHostPort(rawHost, defaultPort string) (host, port string, err error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", "", errors.New("missing target host")
	}
	if strings.Contains(trimmed, ":") {
		if !strings.HasPrefix(trimmed, "[") && strings.Count(trimmed, ":") > 1 {
			// Bare IPv6 without brackets/port.
			return normalizeHost(trimmed), defaultPort, nil
		}
		h, p, splitErr := net.SplitHostPort(trimmed)
		if splitErr != nil {
			return "", "", fmt.Errorf("invalid host:port %q", rawHost)
		}
		portNum, numErr := strconv.Atoi(p)
		if numErr != nil || portNum <= 0 || portNum > 65535 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		return normalizeHost(h), p, nil
	}
	return normalizeHost(trimmed), defaultPort, nil
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func isForbiddenHostname(host string) bool {
	if host == "" {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".arpa") {
		return true
	}
	// Reject single-label hostnames and alternate IPv4 numeric/hex/octal notations (e.g. 2130706433, 0x7f000001, 0x7f.0.0.1).
	if !strings.Contains(host, ".") {
		return true
	}
	parts := strings.Split(host, ".")
	allNumeric := true
	for _, part := range parts {
		if !isNumericToken(part) {
			allNumeric = false
			break
		}
	}
	return allNumeric
}

func isNumericToken(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		_, err := strconv.ParseUint(s[2:], 16, 64)
		return err == nil
	}
	_, err := strconv.ParseUint(s, 0, 64)
	return err == nil
}

func cloneURL(u *url.URL) *url.URL {
	c := *u
	return &c
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func stripProxyHeaders(h http.Header) {
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func closeWrite(c net.Conn) error {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

type countingReadCloser struct {
	rc    io.ReadCloser
	count *atomic.Int64
}

// Read reads bytes while counting forwarded payload size.
func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.count.Add(int64(n))
	}
	return n, err
}

// Close closes the underlying ReadCloser.
func (c *countingReadCloser) Close() error {
	return c.rc.Close()
}

var _ = slices.Equal[[]string]
