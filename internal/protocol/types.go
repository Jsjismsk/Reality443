package protocol

import (
	"encoding/json"
	"time"
)

// Version is the R4 v2.0 release identifier.
const Version = "2.0.4"

// NodeRole describes the operational role of a managed server.
type NodeRole string

const (
	RoleController NodeRole = "controller"
	RoleGateway    NodeRole = "gateway"
	RoleAgent      NodeRole = "agent"
	RoleRelay      NodeRole = "relay"
	RoleStandalone NodeRole = "standalone"
)

// ValidRole returns true if r is a known node role.
func ValidRole(r NodeRole) bool {
	switch r {
	case RoleController, RoleGateway, RoleAgent, RoleRelay, RoleStandalone:
		return true
	default:
		return false
	}
}

// ConnectionMode determines how Controller reaches an Agent.
type ConnectionMode string

const (
	ModeDirect  ConnectionMode = "direct"
	ModeReverse ConnectionMode = "reverse"
	ModeBoth    ConnectionMode = "both"
)

// AdminRole defines RBAC privileges for Web Console administrators.
type AdminRole string

const (
	AdminRoleAdmin    AdminRole = "admin"
	AdminRoleOperator AdminRole = "operator"
	AdminRoleReadOnly AdminRole = "readonly"
)

// RPCAction enumerates strictly permitted management operations.
// No arbitrary shell execution action exists by design.
type RPCAction string

const (
	ActionStatus         RPCAction = "status"
	ActionMetrics        RPCAction = "metrics"
	ActionApplyXray      RPCAction = "apply_xray"
	ActionApplyRealm     RPCAction = "apply_realm"
	ActionApplyCaddy     RPCAction = "apply_caddy"
	ActionRestartService RPCAction = "restart_service"
	ActionReadLogs       RPCAction = "read_logs"
	ActionFirewallStatus RPCAction = "firewall_status"
	ActionFirewallApply  RPCAction = "firewall_apply"
	ActionFail2banStatus RPCAction = "fail2ban_status"
	ActionNetworkTune    RPCAction = "network_tune"
	ActionCertStatus     RPCAction = "cert_status"
	ActionCertRenew      RPCAction = "cert_renew"
	ActionRunProbe       RPCAction = "run_probe"
	ActionBandwidthTest  RPCAction = "bandwidth_test"
	ActionRotateCert     RPCAction = "rotate_cert"
	ActionUnbind         RPCAction = "unbind"
)

// AllowedRPCActions is the immutable allowlist of Agent RPC actions.
var AllowedRPCActions = map[RPCAction]bool{
	ActionStatus:         true,
	ActionMetrics:        true,
	ActionApplyXray:      true,
	ActionApplyRealm:     true,
	ActionApplyCaddy:     true,
	ActionRestartService: true,
	ActionReadLogs:       true,
	ActionFirewallStatus: true,
	ActionFirewallApply:  true,
	ActionFail2banStatus: true,
	ActionNetworkTune:    true,
	ActionCertStatus:     true,
	ActionCertRenew:      true,
	ActionRunProbe:       true,
	ActionBandwidthTest:  true,
	ActionRotateCert:     true,
	ActionUnbind:         true,
}

// AllowedServices is the strict allowlist of services an Agent may restart or inspect.
var AllowedServices = map[string]bool{
	"r443-xray":  true,
	"r443-caddy": true,
	"r443-web":   true,
	"r4-relay":   true,
	"r4-agent":   true,
	"fail2ban":   true,
}

// AgentRPCRequest is a signed/authenticated management command envelope.
type AgentRPCRequest struct {
	RequestID string          `json:"request_id"`
	Timestamp int64           `json:"timestamp"`
	NodeID    string          `json:"node_id"`
	Action    RPCAction       `json:"action"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// AgentRPCResponse carries the structured outcome of an RPC action.
type AgentRPCResponse struct {
	RequestID string          `json:"request_id"`
	OK        bool            `json:"ok"`
	Error     string          `json:"error,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp"`
}

// PairingBundle holds the one-time registration parameters printed by the Agent.
type PairingBundle struct {
	NodeID      string         `json:"node_id"`
	Endpoint    string         `json:"endpoint"`
	Port        int            `json:"port"`
	PairingPath string         `json:"pairing_path"`
	Token       string         `json:"token"`
	Fingerprint string         `json:"fingerprint"`
	ExpiresAt   time.Time      `json:"expires_at"`
	Mode        ConnectionMode `json:"mode,omitempty"`
}

// PairRequest is sent by Controller to Agent's one-time pairing endpoint.
type PairRequest struct {
	Token          string `json:"token"`
	ControllerID   string `json:"controller_id"`
	ControllerURL  string `json:"controller_url,omitempty"`
	CACertPEM      string `json:"ca_cert_pem"`
	ClientCertPEM  string `json:"client_cert_pem"`
	ClientKeyPEM   string `json:"client_key_pem,omitempty"`
	ControllerCert string `json:"controller_cert_pem"`
	AllowIPs       string `json:"allow_ips,omitempty"`
}

// PairResponse returns the Agent identity and metadata after pairing succeeds.
type PairResponse struct {
	OK          bool          `json:"ok"`
	NodeID      string        `json:"node_id"`
	Fingerprint string        `json:"fingerprint"`
	Info        SystemMetrics `json:"info"`
	Error       string        `json:"error,omitempty"`
}

// SystemMetrics summarizes host health and network facts reported by an Agent.
type SystemMetrics struct {
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Kernel        string            `json:"kernel"`
	Arch          string            `json:"arch"`
	AgentVersion  string            `json:"agent_version"`
	IPv4          string            `json:"ipv4,omitempty"`
	IPv6          string            `json:"ipv6,omitempty"`
	CPUPercent    float64           `json:"cpu_percent"`
	MemPercent    float64           `json:"mem_percent"`
	MemTotalMB    int64             `json:"mem_total_mb"`
	MemUsedMB     int64             `json:"mem_used_mb"`
	DiskPercent   float64           `json:"disk_percent"`
	DiskTotalGB   float64           `json:"disk_total_gb"`
	DiskUsedGB    float64           `json:"disk_used_gb"`
	NetRxBps      int64             `json:"net_rx_bps"`
	NetTxBps      int64             `json:"net_tx_bps"`
	NetRxBytes    int64             `json:"net_rx_bytes"`
	NetTxBytes    int64             `json:"net_tx_bytes"`
	UptimeSeconds int64             `json:"uptime_seconds"`
	LoadAvg1      float64           `json:"load_avg_1"`
	Services      map[string]string `json:"services,omitempty"`
	CollectedAt   time.Time         `json:"collected_at"`
}

// ProbeRequest instructs an Agent to measure a specific target or outbound.
type ProbeRequest struct {
	LineID      string `json:"line_id,omitempty"`
	ProbeType   string `json:"probe_type"` // tcp, dns, tls, https_proxy, relay_landing, egress_ip, cert
	Target      string `json:"target"`
	Port        int    `json:"port,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
	ProxySOCKS  string `json:"proxy_socks,omitempty"`
	TimeoutMS   int    `json:"timeout_ms,omitempty"`
}

// ProbeResult is the measurement outcome from an Agent or Controller probe.
type ProbeResult struct {
	NodeID     string    `json:"node_id"`
	LineID     string    `json:"line_id,omitempty"`
	ProbeType  string    `json:"probe_type"`
	Target     string    `json:"target"`
	OK         bool      `json:"ok"`
	LatencyMS  float64   `json:"latency_ms"`
	LossPct    float64   `json:"loss_pct"`
	EgressIP   string    `json:"egress_ip,omitempty"`
	CertExpiry time.Time `json:"cert_expiry,omitempty"`
	Error      string    `json:"error,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// FailoverPolicy configures automatic backup switching for an IX relay line.
type FailoverPolicy struct {
	Enabled             bool `json:"enabled"`
	FailThreshold       int  `json:"fail_threshold"`        // default 3
	RecoverThreshold    int  `json:"recover_threshold"`     // default 5
	CooldownSeconds     int  `json:"cooldown_seconds"`      // default 180
	AutoFailback        bool `json:"auto_failback"`         // default true
	AllowCrossCountry   bool `json:"allow_cross_country"`   // default false
}

// DefaultFailoverPolicy returns the recommended safe failover defaults.
func DefaultFailoverPolicy() FailoverPolicy {
	return FailoverPolicy{
		Enabled:           true,
		FailThreshold:     3,
		RecoverThreshold:  5,
		CooldownSeconds:   180,
		AutoFailback:      true,
		AllowCrossCountry: false,
	}
}

// XHTTPOpts configures Xray XHTTP / Mihomo xhttp-opts with mobile-stable defaults.
type XHTTPOpts struct {
	Path               string         `json:"path" yaml:"path"`
	Host               string         `json:"host" yaml:"host"`
	Mode               string         `json:"mode" yaml:"mode"` // auto (default), stream-one, stream-up, packet-up
	MaxConcurrency     string         `json:"max_concurrency,omitempty" yaml:"max-concurrency,omitempty"`
	MaxConnections     int            `json:"max_connections,omitempty" yaml:"max-connections,omitempty"`
	CMaxReuseTimes     string         `json:"c_max_reuse_times,omitempty" yaml:"c-max-reuse-times,omitempty"`
	HMaxRequestTimes   string         `json:"h_max_request_times,omitempty" yaml:"h-max-request-times,omitempty"`
	HMaxReusableSecs   string         `json:"h_max_reusable_secs,omitempty" yaml:"h-max-reusable-secs,omitempty"`
	HKeepAlivePeriod   int            `json:"h_keep_alive_period,omitempty" yaml:"h-keep-alive-period,omitempty"`
	Extra              map[string]any `json:"extra,omitempty" yaml:"extra,omitempty"`
}

// DefaultXHTTPOpts returns mobile CGNAT-resilient XHTTP settings.
func DefaultXHTTPOpts(path, host string) XHTTPOpts {
	return XHTTPOpts{
		Path:             path,
		Host:             host,
		Mode:             "auto",
		MaxConcurrency:   "16-32",
		MaxConnections:   0,
		CMaxReuseTimes:   "64-128",
		HMaxRequestTimes: "600-900",
		HMaxReusableSecs: "1800-3000",
		HKeepAlivePeriod: 30,
	}
}

// ApplyConfigPayload carries a validated config artifact for transactional apply.
type ApplyConfigPayload struct {
	Content   string `json:"content"`
	Restart   bool   `json:"restart"`
	ConfigVer string `json:"config_ver,omitempty"`
}

// ServicePayload targets a specific allowlisted service.
type ServicePayload struct {
	Service string `json:"service"`
	Action  string `json:"action,omitempty"` // restart, reload, start, stop, status
}

// ReadLogsPayload configures sanitized log inspection.
type ReadLogsPayload struct {
	Service string `json:"service"`
	Lines   int    `json:"lines"`
}

// TunePayload requests reversible TCP tuning.
type TunePayload struct {
	Profile string `json:"profile"` // status, cake, fq, undo
}

// TunnelFrame wraps RPC or heartbeat messages on the reverse mTLS WebSocket tunnel.
type TunnelFrame struct {
	Type      string            `json:"type"` // rpc_req, rpc_resp, heartbeat, metrics, probe
	Request   *AgentRPCRequest  `json:"request,omitempty"`
	Response  *AgentRPCResponse `json:"response,omitempty"`
	Metrics   *SystemMetrics    `json:"metrics,omitempty"`
	Probe     *ProbeResult      `json:"probe,omitempty"`
	Timestamp int64             `json:"timestamp"`
}
