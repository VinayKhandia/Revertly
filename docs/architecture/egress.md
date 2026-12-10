# Revertly Egress Proxy & Container Network Isolation Architecture

Revertly treats network access inside agent runs as **deny-by-default**. Outbound network access is only permitted through a daemon-owned HTTP/CONNECT proxy paired with an internal-only Docker network.

---

## 1. Network Topology: `--network=none` vs Internal-Only Proxy Network

### Default Mode (Empty Allowlist)
When a run has **no domain allowlist** (the default):
- `docker.Executor` passes `--network=none`.
- No `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, or `https_proxy` variables are set inside the container.
- The container has only loopback (`lo`), preventing all TCP, UDP, DNS, and ICMP traffic cleanly at the Linux network namespace level.

### Allowlisted Mode (Non-Empty Allowlist)
When a policy or run configuration defines one or more allowed domain patterns (`exact` or `*.suffix`):
1. The host daemon runs `egress.Proxy` (a forward HTTP + `CONNECT` proxy).
2. `docker.Executor` creates a dedicated per-run internal Docker network:
   `docker network create --internal --label revertly.run=<id> revertly-egress-<id>`
   - `--internal` removes the external bridge route / internet gateway from the container's network namespace.
   - Containers on `--internal` cannot send raw packets to public IPs, external DNS (`UDP/53`), SSH (`TCP/22`), or link-local metadata endpoints (`169.254.169.254`).
3. `docker.Executor` attaches the container to that internal network and injects `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, and `https_proxy` pointing to the daemon proxy (`--add-host=host.docker.internal:host-gateway` on macOS/Docker Desktop/Colima or the internal bridge gateway on Linux).
4. At `Destroy`, `docker.Executor` removes containers and tears down `revertly-egress-<id>`.

---

## 2. Proxy Security Controls

Every request entering `egress.Proxy` passes these fail-closed gates before any socket is opened:

1. **Allowlist Matching (`exact` and `*.suffix`)**:
   - Empty allowlist returns `403 Forbidden`.
   - Patterns reject empty values, bare `*`, single-label wildcards (`*.com`), IP literals, and ports.
   - `*.example.com` matches subdomains (`api.example.com`, `a.b.example.com`) without matching `evil-example.com` or bare `example.com` unless explicitly listed.
2. **Literal & Private/Metadata IP Blocking (SSRF)**:
   - Direct IPv4/IPv6 literals (including bracketed IPv6, IPv4-mapped IPv6 `::ffff:127.0.0.1`, and integer/hex/octal numeric host encodings) are rejected immediately with `403`.
   - Localhost and reserved internal DNS suffixes (`.localhost`, `.local`, `.internal`) are rejected.
3. **DNS Rebinding Prevention (Resolve-Once, Verify-All, Pin-IP)**:
   - For each request, the proxy resolves the domain **once** via its configured `Resolver`.
   - **Every** returned IP address is unwrapped (`netip.Addr.Unmap()`) and checked against non-public ranges: loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local / cloud metadata (`169.254.0.0/16` including `169.254.169.254`, `fe80::/10`), CGNAT (`100.64.0.0/10`), unspecified, multicast, and benchmarking/reserved prefixes.
   - If zero IPs resolve or **any** IP is non-public, the request is denied with `403`.
   - The connection dials the validated resolved IP directly (`net.JoinHostPort(resolvedIP, port)`) with persistent keep-alive pooling disabled (`DisableKeepAlives: true`) so Go's HTTP stack never triggers a second resolution or reuses a connection after allowlist/DNS changes.
4. **Redirect Re-Verification**:
   - On `3xx` forward HTTP responses carrying a `Location` header, the proxy resolves the redirect URL, checks scheme (`http`/`https` only), checks the redirect destination against the allowlist + single-shot DNS + public-IP gate, and returns `403 Forbidden` before returning disallowed redirect responses to the client.
   - Subsequent requests on allowed redirects go through the full proxy pipeline again.
5. **Ledger Audit Trail**:
   - Every allowed and denied request writes a hash-chained `"egress"` entry to `internal/ledger` recording `domain`, `method`, `bytes`, and `decision` (`allow` or `deny`).
   - `revertly egress allow <domain> --run <id>` persists explicit allowlist grants in SQLite and logs an `"egress"` decision entry.

---

## 3. Honest Limits (What Is NOT Covered)

1. **Non-HTTP protocols are blocked by network design, not by the proxy**:
   - Raw TCP, UDP, DNS queries, SSH (`git+ssh`), ICMP, and custom protocols bypass `HTTP_PROXY` environment variables. Revertly blocks them solely because the container runs under `--network=none` or an `--internal` Docker bridge without external routing—if a container runtime misconfigures `--internal` routing, the HTTP proxy itself never sees non-HTTP packets.
2. **HTTPS `CONNECT` opacity (No TLS MITM)**:
   - Because Revertly does not perform TLS Man-in-the-Middle decryption inside `CONNECT` tunnels, `CONNECT` inspects only the target host and port (`443` by default), logs aggregate tunnel bytes, and cannot inspect inner HTTPS request paths or HTTPS response `3xx` redirect headers. Domain allowlist and DNS-rebinding defenses still apply at tunnel establishment.
3. **Cooperative client proxy compliance for inside-proxy behavior**:
   - Well-behaved HTTP clients honor `HTTP(S)_PROXY`. A process ignoring `HTTP_PROXY` simply fails to connect externally under `--internal` / `--network=none` rather than falling back to direct egress.
4. **External data exfiltration via allowed domains**:
   - If a policy explicitly allows `api.github.com` or `*.googleapis.com`, the proxy cannot prevent an agent from posting data to an attacker-owned resource hosted *on that allowlisted domain*. Keep allowlists minimal and scoped per run.
5. **Local Docker daemon bridge reachability**:
   - Binding the host proxy so a container on `--internal` can reach it varies slightly across Linux host bridges vs macOS Docker Desktop / Colima (`host.docker.internal:host-gateway` vs bridge gateway IP). Misconfigured host firewall rules can block container-to-proxy connectivity even for allowlisted domains (failing closed).
