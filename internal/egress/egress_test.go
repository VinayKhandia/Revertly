package egress_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/egress"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

type fakeResolver struct {
	mu      sync.Mutex
	lookups atomic.Int32
	records map[string][]net.IPAddr
	onHost  func(host string, call int32) ([]net.IPAddr, error)
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	n := f.lookups.Add(1)
	f.mu.Lock()
	fn := f.onHost
	recs := f.records[strings.ToLower(strings.TrimSuffix(host, "."))]
	f.mu.Unlock()
	if fn != nil {
		return fn(host, n)
	}
	if len(recs) == 0 {
		return nil, errors.New("nxdomain")
	}
	return recs, nil
}

func openTestLedger(t *testing.T) (*store.SQLiteStore, *ledger.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(dir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	return st, lg
}

func startProxyServer(t *testing.T, p *egress.Proxy) (*url.URL, *http.Client) {
	t.Helper()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(u),
		},
		Timeout: 10 * time.Second,
	}
	return u, client
}

// simulatedPublicIP is an IANA public documentation/example IPv4 address used in unit tests;
// our test DialContext maps connections targeting simulatedPublicIP:<port> directly to local httptest servers
// so production public-IP validation remains strictly enforced with zero external network traffic.
const simulatedPublicIP = "93.184.216.34"

func mapPublicIPDialer(t *testing.T, realTargetAddr string, dialCount *atomic.Int32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialCount != nil {
			dialCount.Add(1)
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != simulatedPublicIP {
			return nil, errors.New("test dialer refused non-simulated-public target " + addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, realTargetAddr)
	}
}

func TestEgressDefaultEmptyAllowlistDeniesAndLogs403(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg := openTestLedger(t)

	var dials atomic.Int32
	p, err := egress.NewProxy(egress.Config{
		RunID:    "run-empty",
		Ledger:   lg,
		Resolver: &fakeResolver{records: map[string][]net.IPAddr{"api.github.com": {{IP: net.ParseIP(simulatedPublicIP)}}}},
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("should never dial " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	resp, err := client.Get("http://api.github.com/zen")
	if err != nil {
		t.Fatalf("proxy GET failed: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden with empty allowlist, got %d", resp.StatusCode)
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 dial calls on denied request, got %d", dials.Load())
	}

	entries, err := lg.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 ledger entry, got len=%d err=%v", len(entries), err)
	}
	if entries[0].Kind != "egress" || entries[0].Decision != "deny" || !strings.Contains(entries[0].PayloadRedacted, "api.github.com") {
		t.Fatalf("unexpected ledger entry: %+v", entries[0])
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestEgressDomainMatchingAndValidation(t *testing.T) {
	t.Parallel()

	invalidPatterns := []string{"", "*", "*.*", "*.com", "127.0.0.1", "169.254.169.254", "https://api.github.com", "api.github.com:443", "bad host"}
	for _, pat := range invalidPatterns {
		if _, err := egress.ValidateDomainPattern(pat); err == nil {
			t.Fatalf("expected ValidateDomainPattern(%q) to fail closed", pat)
		}
	}

	if !egress.MatchDomain("api.github.com", "API.GitHub.com.") {
		t.Fatal("exact match should normalize case and trailing dot")
	}
	if !egress.MatchDomain("*.github.com", "raw.github.com") || !egress.MatchDomain("*.github.com", "a.b.github.com") {
		t.Fatal("wildcard suffix should match nested subdomains")
	}
	if egress.MatchDomain("*.github.com", "github.com") {
		t.Fatal("wildcard *.github.com must not match bare apex github.com")
	}
	if egress.MatchDomain("*.github.com", "evilgithub.com") {
		t.Fatal("wildcard *.github.com must not match evilgithub.com")
	}
}

func TestEgressAllowedHTTPAndConnectPassesAndLogsBytes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg := openTestLedger(t)

	upstreamHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("hello-from-allowed-http"))
	}))
	defer upstreamHTTP.Close()
	httpTargetAddr := strings.TrimPrefix(upstreamHTTP.URL, "http://")

	var dials atomic.Int32
	resolver := &fakeResolver{
		records: map[string][]net.IPAddr{
			"api.allowed.test":  {{IP: net.ParseIP(simulatedPublicIP)}},
			"sub.wildcard.test": {{IP: net.ParseIP(simulatedPublicIP)}},
		},
	}

	p, err := egress.NewProxy(egress.Config{
		RunID:       "run-allow",
		Allowlist:   []string{"api.allowed.test", "*.wildcard.test"},
		Ledger:      lg,
		Resolver:    resolver,
		DialContext: mapPublicIPDialer(t, httpTargetAddr, &dials),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	resp, err := client.Get("http://api.allowed.test/v1/data")
	if err != nil {
		t.Fatalf("allowed HTTP GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello-from-allowed-http" {
		t.Fatalf("unexpected allowed response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Verify wildcard suffix match works too.
	resp2, err := client.Post("http://sub.wildcard.test/upload", "text/plain", strings.NewReader("payload-bytes"))
	if err != nil {
		t.Fatalf("allowed wildcard POST: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for wildcard host, got %d", resp2.StatusCode)
	}

	entries, err := lg.List(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 ledger entries, got len=%d err=%v", len(entries), err)
	}
	for _, e := range entries {
		if e.Kind != "egress" || e.Decision != "allow" {
			t.Fatalf("expected allow egress entry, got %+v", e)
		}
	}
	if !strings.Contains(entries[0].PayloadRedacted, "api.allowed.test") || !strings.Contains(entries[0].PayloadRedacted, `"method":"GET"`) {
		t.Fatalf("missing domain/method metadata in %s", entries[0].PayloadRedacted)
	}

	// Verify HTTPS CONNECT tunnel works cleanly against an allowed TLS target.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("hello-over-connect"))
	}))
	defer tlsSrv.Close()
	tlsURL, _ := url.Parse(tlsSrv.URL)
	_, tlsPortStr, _ := net.SplitHostPort(tlsURL.Host)
	tlsPort, _ := strconv.Atoi(tlsPortStr)

	pTLS, err := egress.NewProxy(egress.Config{
		RunID:               "run-connect",
		Allowlist:           []string{"tls.allowed.test"},
		Ledger:              lg,
		Resolver:            &fakeResolver{records: map[string][]net.IPAddr{"tls.allowed.test": {{IP: net.ParseIP(simulatedPublicIP)}}}},
		DialContext:         mapPublicIPDialer(t, tlsURL.Host, nil),
		AllowedConnectPorts: []int{443, tlsPort},
	})
	if err != nil {
		t.Fatalf("NewProxy TLS: %v", err)
	}
	proxyURL, _ := startProxyServer(t, pTLS)
	tlsClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // #nosec G402 -- tests local httptest.NewTLSServer self-signed cert
			},
		},
		Timeout: 10 * time.Second,
	}
	cResp, err := tlsClient.Get("https://tls.allowed.test:" + tlsPortStr + "/secure")
	if err != nil {
		t.Fatalf("CONNECT GET failed: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK || string(cBody) != "hello-over-connect" {
		t.Fatalf("unexpected CONNECT response: status=%d body=%q", cResp.StatusCode, string(cBody))
	}

	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestEgressBlocksPrivateMetadataAndIPLiterals(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg := openTestLedger(t)

	var dials atomic.Int32
	p, err := egress.NewProxy(egress.Config{
		RunID:     "run-ssrf",
		Allowlist: []string{"api.allowed.test"},
		Ledger:    lg,
		Resolver:  &fakeResolver{},
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("should never dial SSRF target " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	blockedTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/",
		"http://[::1]:8080/",
		"http://[::ffff:169.254.169.254]/",
		"http://10.0.0.1/",
		"http://172.16.0.5/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://localhost:8080/",
		"http://metadata.internal/",
		"http://printer.local/",
	}
	for _, target := range blockedTargets {
		resp, reqErr := client.Get(target)
		if reqErr != nil {
			t.Fatalf("GET %s transport error: %v", target, reqErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for SSRF target %s, got %d", target, resp.StatusCode)
		}
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 dial attempts for SSRF targets, got %d", dials.Load())
	}
	entries, err := lg.List(ctx)
	if err != nil || len(entries) != len(blockedTargets) {
		t.Fatalf("expected %d denied ledger rows, got %d err=%v", len(blockedTargets), len(entries), err)
	}
}

func TestEgressRedirectToBlockedDomainOrMetadataBlocked(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg := openTestLedger(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-blocked":
			http.Redirect(w, r, "http://evil.blocked.test/steal", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam", http.StatusFound)
		case "/to-allowed":
			http.Redirect(w, r, "http://cdn.allowed.test/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte("redirect-ok"))
		}
	}))
	defer upstream.Close()
	targetAddr := strings.TrimPrefix(upstream.URL, "http://")

	var dials atomic.Int32
	p, err := egress.NewProxy(egress.Config{
		RunID:     "run-redir",
		Allowlist: []string{"api.allowed.test", "cdn.allowed.test"},
		Ledger:    lg,
		Resolver: &fakeResolver{
			records: map[string][]net.IPAddr{
				"api.allowed.test":  {{IP: net.ParseIP(simulatedPublicIP)}},
				"cdn.allowed.test":  {{IP: net.ParseIP(simulatedPublicIP)}},
				"evil.blocked.test": {{IP: net.ParseIP(simulatedPublicIP)}},
			},
		},
		DialContext: mapPublicIPDialer(t, targetAddr, &dials),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	for _, path := range []string{"/to-blocked", "/to-metadata"} {
		resp, err := client.Get("http://api.allowed.test" + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for redirect %s, got %d", path, resp.StatusCode)
		}
	}

	// Redirect to another allowlisted public domain succeeds cleanly.
	respOK, err := client.Get("http://api.allowed.test/to-allowed")
	if err != nil {
		t.Fatalf("GET /to-allowed: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || string(bodyOK) != "redirect-ok" {
		t.Fatalf("expected allowed redirect to finish 200 ok, got %d body=%q", respOK.StatusCode, string(bodyOK))
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestEgressDNSRebindingBlockedAndSingleLookupEnforced(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg := openTestLedger(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("public-ok"))
	}))
	defer upstream.Close()
	targetAddr := strings.TrimPrefix(upstream.URL, "http://")

	var dials atomic.Int32
	resolver := &fakeResolver{
		onHost: func(_ string, call int32) ([]net.IPAddr, error) {
			switch call {
			case 1:
				// First resolution: public IP.
				return []net.IPAddr{{IP: net.ParseIP(simulatedPublicIP)}}, nil
			case 2:
				// Second resolution: DNS rebinds to metadata IP 169.254.169.254.
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			default:
				// Third resolution: split response mixing public + private loopback.
				return []net.IPAddr{
					{IP: net.ParseIP(simulatedPublicIP)},
					{IP: net.ParseIP("127.0.0.1")},
				}, nil
			}
		},
	}

	p, err := egress.NewProxy(egress.Config{
		RunID:       "run-rebind",
		Allowlist:   []string{"rebind.allowed.test"},
		Ledger:      lg,
		Resolver:    resolver,
		DialContext: mapPublicIPDialer(t, targetAddr, &dials),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	// Call 1: single DNS lookup, dials public IP once, returns 200.
	r1, err := client.Get("http://rebind.allowed.test/step1")
	if err != nil {
		t.Fatalf("Call 1 GET: %v", err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK || resolver.lookups.Load() != 1 || dials.Load() != 1 {
		t.Fatalf("Call 1 expected 200 + 1 lookup + 1 dial, got status=%d lookups=%d dials=%d", r1.StatusCode, resolver.lookups.Load(), dials.Load())
	}

	// Call 2: DNS rebound to 169.254.169.254 -> MUST block 403 and NEVER dial!
	r2, err := client.Get("http://rebind.allowed.test/step2")
	if err != nil {
		t.Fatalf("Call 2 GET: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden || dials.Load() != 1 {
		t.Fatalf("Call 2 rebinding to 169.254.169.254 expected 403 and 0 extra dials, got status=%d dials=%d", r2.StatusCode, dials.Load())
	}

	// Call 3: mixed public + loopback DNS reply -> MUST fail closed 403 and NEVER dial!
	r3, err := client.Get("http://rebind.allowed.test/step3")
	if err != nil {
		t.Fatalf("Call 3 GET: %v", err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden || dials.Load() != 1 {
		t.Fatalf("Call 3 mixed DNS expected 403 and 0 extra dials, got status=%d dials=%d", r3.StatusCode, dials.Load())
	}

	if egress.IsPublicIP(netip.MustParseAddr("169.254.169.254")) {
		t.Fatal("169.254.169.254 must never be considered public")
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestEgressDynamicAllowlistFromStore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, lg := openTestLedger(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("dynamic-ok"))
	}))
	defer upstream.Close()
	targetAddr := strings.TrimPrefix(upstream.URL, "http://")

	p, err := egress.NewProxy(egress.Config{
		RunID: "run-dyn",
		DynamicAllowlist: func(callCtx context.Context, runID string) ([]string, error) {
			recs, lErr := st.ListEgressRules(callCtx, runID)
			if lErr != nil {
				return nil, lErr
			}
			out := make([]string, 0, len(recs))
			for _, r := range recs {
				out = append(out, r.Pattern)
			}
			return out, nil
		},
		Ledger:      lg,
		Resolver:    &fakeResolver{records: map[string][]net.IPAddr{"api.dynamic.test": {{IP: net.ParseIP(simulatedPublicIP)}}}},
		DialContext: mapPublicIPDialer(t, targetAddr, nil),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	_, client := startProxyServer(t, p)

	// Initially empty => 403.
	r1, err := client.Get("http://api.dynamic.test/ping")
	if err != nil {
		t.Fatalf("GET before allow: %v", err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 before dynamic grant, got %d", r1.StatusCode)
	}

	// Persist rule in SQLite (same path used by `revertly egress allow`).
	if err := st.SaveEgressRule(ctx, store.EgressRuleRecord{
		ID:        "eg-dyn-1",
		RunID:     "run-dyn",
		Pattern:   "*.dynamic.test",
		GrantedBy: "cli",
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("SaveEgressRule: %v", err)
	}

	r2, err := client.Get("http://api.dynamic.test/ping")
	if err != nil {
		t.Fatalf("GET after allow: %v", err)
	}
	body, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK || string(body) != "dynamic-ok" {
		t.Fatalf("expected 200 dynamic-ok after SaveEgressRule, got status=%d body=%q", r2.StatusCode, string(body))
	}
}
