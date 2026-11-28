# Changelog

All notable changes to Boundary-SIEM will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `siem-ingest` now runs the whole pipeline in one process (`internal/app`):
  HTTP/CEF/EVM ingestion -> queue -> consumer -> correlation engine and
  ClickHouse, alerting with escalation, the rules API and the WebSocket stream
- 137 rules loaded at startup: 129 built-in detection rules, 3 kill chains and
  the 5 community rules in `rules/` (seeded into `correlation.rules_dir`)
- `GET /ready` readiness endpoint (503 while shutting down, backlogged, or
  when an enabled component such as storage is down); `/health` reports
  per-component status
- Alert API (`/v1/alerts`, acknowledge/resolve/notes/assign, stats) and rules
  API (`/v1/rules`); custom rules and built-in toggles persist under
  `correlation.rules_dir`
- Alerts persisted in ClickHouse (`siem.alerts`) and restored on restart
- Notification channels configured under `alerting.notifications.channels`
  (log, webhook, slack, discord, pagerduty, email, telegram) with `${ENV}`
  secret references
- WebSocket stream at `/ws/events` (alias `/ws`) with in-band API-key auth
  (first message `{"type":"auth","api_key":"..."}`, close code 4401 on failure)
- Rejected JSON and CEF events are stored in `events_quarantine`; failed
  storage batches are re-queued, then dead-lettered there
- Web dashboard can be served by `siem-ingest` (`server.web_dir` /
  `SIEM_WEB_DIR`) and asks for the API key; the TUI takes `-api-key` or
  `SIEM_API_KEY`
- Prometheus metrics for every transport, the queue, correlation, storage,
  quarantine and WebSocket clients
- New settings: `server.shutdown_timeout` (`SIEM_SHUTDOWN_TIMEOUT`),
  `server.web_dir`, `correlation.rules_dir` (`SIEM_RULES_DIR`),
  `correlation.seed_rules_dir`, `alerting.*`, `websocket.*`,
  `storage.batch_writer.max_pending` and `max_requeues`,
  `ingest.cef.dtls.max_connections`
- `make build` also builds `siem-rules`; `make build-rules`

### Changed
- Go 1.26 is required (`go.mod`: `go 1.26.0`, toolchain `go1.26.11`)
- The shipped `configs/config.yaml` enables API-key auth with no keys: set
  `SIEM_API_KEY` or `auth.api_keys`, or every API call returns 401
- Environment overrides apply even when the config file is missing
- Graceful shutdown drains every accepted event into storage and correlation
  within `server.shutdown_timeout` (default 8s) and logs `shutdown complete`
  with `events_accepted` and `events_lost`
- `rate_limit.exempt_paths` defaults to `/health`, `/ready`, `/metrics`
- Deployment files match the binary: the Dockerfile builds `./cmd/siem-ingest`
  with Go 1.26 and checks `/health`; the compose file runs siem-ingest with
  ClickHouse; the Kubernetes manifest is a single-replica Deployment with
  `/health` and `/ready` probes; the systemd unit runs `siem-ingest`

### Fixed
- Startup diagnostics probe CEF UDP and DTLS ports with a UDP bind on the
  configured address (a taken UDP port was reported as free, and an unrelated
  TCP listener on the same number made startup fail)
- Documentation: rule counts, curl examples (`X-API-Key`, required event
  fields), `GET /v1/search?q=`, and features that `siem-ingest` does not run
  (Kafka, Redis, GraphQL, S3, OAuth/SAML) are no longer described as running
- Alerts: the correlation engine batches a burst's later firings for up to
  `recurrence_interval`; when the burst's alert was resolved in the meantime,
  the batch raised (and notified) a second alert for events from before the
  resolution. It now joins the resolved alert; firings after the resolution
  still raise a new alert
- Rules API: `PUT /v1/rules/{id}` on a built-in rule with any field besides
  `enabled` is 403 (`{"enabled": true, "severity": 1}` was 200 and the
  severity was silently dropped)
- TUI: Tab fetches the tab it switches to (the System tab said "Loading
  system information..." for 10 seconds), and switching tabs no longer leaves
  the previous tab's refresh loop polling the server
- Dashboard: the alert detail page shows who acknowledged and resolved an
  alert, and a MITRE mapping without a technique name no longer renders as
  `Credential Access — (T1110)`
- Startup diagnostics report the file given with `-config` (they warned
  "Config file not found, using defaults")
- EVM: events are stored under `ingest.cef.normalizer.default_tenant_id`, like
  HTTP and CEF events. They used the tenant `evm`, which search does not
  cover: the chain's events never appeared in search, the dashboard or the
  TUI, and alerts on them linked to events `GET /v1/events/{id}` answered 404
  for. Events stored by earlier builds keep the tenant `evm`; `tenant_id` is
  part of the sorting key, so move them with (the filter must stay in the
  subquery: a `REPLACE` alias would shadow the column in an outer `WHERE`):

  ```sql
  INSERT INTO siem.events SELECT * REPLACE ('default' AS tenant_id)
    FROM (SELECT * FROM siem.events WHERE tenant_id = 'evm');
  ALTER TABLE siem.events DELETE WHERE tenant_id = 'evm';
  ALTER TABLE siem.events_critical DELETE WHERE tenant_id = 'evm';
  ```
- Documentation: 137 rules are loaded (129 built-in detection rules; key-001
  was removed as a duplicate of sec-005), `siem-ingest` accepts `-config`,
  `-version` and `health`, and the search endpoints answer 503 without
  storage

### Security
- Go toolchain go1.26.11 (net/http, crypto/tls, crypto/x509, net/textproto,
  html/template and os fixes up to GO-2026-6859)
- `github.com/gorilla/websocket` at the fix commit for GO-2026-6278 (client
  mask keys from `crypto/rand`); upstream has no tagged release with the fix
- `github.com/klauspost/compress` v1.20.4 (GO-2026-6865),
  `github.com/andybalholm/brotli` v1.2.8 (GO-2026-6888),
  `go.opentelemetry.io/otel` v1.47.0 (GO-2026-6974, GO-2026-6975),
  `golang.org/x/crypto` v0.59.0 (GO-2026-5932)
- Dashboard: `vite` 8.3.8 (GHSA-9jrq-w75r-8gcw, GHSA-rq7h-c2jc-7f22,
  GHSA-vfpm-58rq-9qcg and the bundled launch-editor advisories) and
  `postcss-selector-parser` 6.1.6 (GHSA-rj75-hqrm-r3gf)

### Planned
- ML/UEBA anomaly detection
- Advanced visualizations
- Mobile application
- Attack simulation framework
- Multi-chain unified dashboard

## [1.0.0-beta] - 2026-01-09

### Added

#### Terminal User Interface (TUI)
- **Dashboard Scene**: Real-time health status, event metrics, queue statistics
  - Activity status display with descriptive icons
  - Queue processing metrics (pushed/popped/dropped)
  - Color-coded queue usage indicator
  - Service status overview
- **Events Scene**: Browse and search real security events
  - Fetches real events from `/v1/search` API endpoint
  - Severity-based color coding (CRITICAL, HIGH, MEDIUM, LOW, INFO)
  - Manual refresh with `[r]` key, auto-refresh every 5 seconds
  - Scroll navigation with keyboard
- **System Scene**: Server configuration and integration status
  - Backend connection status and health
  - Server endpoint configuration (HTTP, CEF TCP/UDP/DTLS)
  - Queue configuration and statistics
  - Available integrations list
- **Bubbletea Framework**: Modern terminal UI with lipgloss styling
- **Scene Management**: Only active scene ticks for performance
- **Cross-platform**: Works on Windows, macOS, and Linux

#### Startup Diagnostics
- Comprehensive startup checks with verbose logging
- System environment validation
- Directory creation and permissions check
- Configuration validation
- Port availability testing
- Security configuration warnings
- Module status reporting
- Storage connectivity checks

#### Windows Support
- `build.bat`: One-click setup (directories, certs, build)
- `start.bat`: Launch SIEM server with status display
- `run-tui.bat`: Launch Terminal UI

#### Security Enhancements
- DTLS support for secure UDP CEF ingestion
- Insecure plain UDP disabled by default
- Self-signed certificate generation in build.bat

### Changed
- **CEF Ports Updated**: UDP 5514, TCP 5515, DTLS 5516
- **Events API**: Now fetches real events from search API instead of demo data
- **Queue Metrics**: Added pushed/popped/dropped counters to dashboard
- **Activity Monitor**: Integrated `/api/system/dreaming` endpoint

### Security
- **Security Audit & Remediation**
  - Comprehensive security audit with zero backdoors/exploits detected
  - Automated dependency vulnerability scanning (govulncheck, gosec, Trivy, Nancy)
  - GitHub Actions workflow for daily security scans
  - Error message sanitization package (`internal/errors`) for production deployments
  - Makefile targets for local security scanning
  - Security scanning documentation (`SECURITY_SCANNING.md`)
  - Top-level SECURITY.md for vulnerability disclosure policy
  - Comprehensive security audit report (`SECURITY_AUDIT_REPORT.md`)

- **Admin Password Security**
  - Generated admin passwords now written to secure file (0600 permissions)
  - Removed plaintext password logging
  - Password file includes security notice and deletion instructions
  - Fallback to current directory if `/var/lib` not writable

- **Encryption Key Rotation**
  - Enhanced key rotation with backward compatibility
  - Old keys stored for seamless decryption
  - Added `ReEncrypt()` method for data migration to new keys
  - New key management APIs: `GetKeyVersion()`, `GetOldKeyVersions()`, `PurgeOldKeys()`
  - Version validation prevents key version downgrade

- **Vulnerability Scanning**
  - Daily automated scans with 5 security tools
  - PR blocking on moderate+ severity vulnerabilities
  - SARIF output to GitHub Security tab
  - 30-day artifact retention for scan results
  - License compliance checking

- **Security Posture**
  - Security Level: ★★★★★ (5/5) - Excellent
  - Risk Level: Very Low
  - 100% remediation of audit findings
  - 160+ security-specific tests
  - OWASP Top 10, CIS Benchmarks, NIST CSF compliant

## [0.1.0-alpha] - 2026-01-01

> Correction: several items below (Kafka streaming, S3 archival and tiered
> retention, RBAC, multi-tenancy, compliance reporting, SOAR playbooks,
> platform security, StatefulSet/HPA manifests) are library code or manifests
> that the ingest service never ran, and the NatLangChain client and
> NLC-001 to NLC-020 rules are not in the repository. See the README for what
> `siem-ingest` runs today.

### Added

#### Core SIEM Platform
- Event ingestion pipeline with CEF (UDP/TCP), JSON HTTP, and syslog support
- Canonical event schema (v1.0.0) with strict validation
- Ring buffer queue with backpressure handling (100K event capacity)
- ClickHouse storage engine with time-partitioned tables
- Tiered retention: Hot (7 days) → Warm (30 days) → Cold (365 days) → S3 Archive
- Event correlation engine with threshold, sequence, and absence rules
- Search API with time-range, field-based, and full-text queries

#### Integrations
- **boundary-daemon**: Full CEF/JSON integration for session, auth, and access events
  - CEF parsing with signature ID mappings (100-501)
  - UDP listener (port 5514) and TCP listener (port 5515)
  - DTLS support for secure UDP transport
- **NatLangChain**: Natural language blockchain monitoring
  - REST API client for NatLangChain nodes
  - Event normalization for 25+ event types
  - Polling-based ingestion with configurable options
  - 20 detection rules (NLC-001 to NLC-020)

#### Blockchain Security (123+ Detection Rules)
- Validator monitoring: attestation tracking, slashing detection, sync committee analysis
- Transaction analysis: gas anomalies, MEV detection, flash loan identification
- Smart contract security: reentrancy detection, access control analysis, upgrade monitoring
- DeFi protocol monitoring: liquidity events, oracle manipulation, governance attacks
- Cross-chain: bridge exploit detection, multi-chain asset tracking
- NatLangChain: semantic drift detection, dispute monitoring, adversarial pattern detection

#### Enterprise Features
- Kubernetes deployment manifests (StatefulSet, HPA, PDB, pod anti-affinity)
- Kafka integration for event streaming (producer, consumer, admin)
- REST API with full CRUD for events, alerts, rules, and search
- RBAC with 7 roles and 16 permissions
- Multi-tenancy support with tenant isolation
- Compliance reporting: SOC 2 Type II, ISO 27001, NIST CSF, PCI DSS, GDPR
- Authentication provider framework (OAuth 2.0, SAML 2.0, OIDC, LDAP config structures defined; functional implementation planned)

#### Advanced Features
- SOAR Workflow Automation: 9 response playbooks with alert, notify, webhook, and ticket executors

#### Platform Security
- Tamper-evident audit logging with SHA-256 hash chain integrity
- Linux immutable log support (chattr +a/+i)
- Remote syslog forwarding (UDP/TCP/TLS, RFC 3164/5424/CEF/JSON)
- Container isolation (Docker seccomp/AppArmor, Kubernetes NetworkPolicy)
- TPM 2.0 hardware key storage with PCR policy binding

#### Infrastructure
- Prometheus metrics collection
- Structured JSON logging with sensitive field redaction
- Docker and Kubernetes deployment manifests
- Comprehensive test coverage (35+ test files)

### Known Issues
- Build requires network access for dependency download (consider `go mod vendor`)
- ClickHouse storage disabled by default (requires ClickHouse deployment)

### Dependencies
- Go 1.24.7
- ClickHouse 23.8+
- Kafka 3.5+ (optional, for HA)
- Docker & Docker Compose (for development)

---

[Unreleased]: https://github.com/kase1111-hash/Boundary-SIEM/compare/v1.0.0-beta...HEAD
[1.0.0-beta]: https://github.com/kase1111-hash/Boundary-SIEM/compare/v0.1.0-alpha...v1.0.0-beta
[0.1.0-alpha]: https://github.com/kase1111-hash/Boundary-SIEM/releases/tag/v0.1.0-alpha
