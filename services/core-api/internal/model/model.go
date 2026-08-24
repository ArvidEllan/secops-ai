// Package model defines the shared data types of the SecOps AI platform.
// Seed records mirror data/seed/*.json; computed fields are added by the
// risk and ASM engines.
package model

// ---------- service catalog / BIA ----------

type Service struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Category          string   `json:"category"`
	Type              string   `json:"type"`
	Tier              string   `json:"tier"`
	OwningPod         string   `json:"owning_pod"`
	RTOHours          float64  `json:"rto_hours"`
	RPOHours          float64  `json:"rpo_hours"`
	Dependencies      []string `json:"dependencies"`
	AffectedBy        []string `json:"affected_by"`
	ExternalProviders []string `json:"external_providers"`
	Products          []string `json:"products"`
	Repository        string   `json:"repository"`
	InternetExposed   bool     `json:"internet_exposed"`
	LastUpdated       string   `json:"last_updated"`
}

// ---------- vulnerabilities ----------

type AffectedService struct {
	ServiceID    string `json:"service_id"`
	ServiceName  string `json:"service_name"`
	OwningPod    string `json:"owning_pod"`
	Tier         string `json:"tier"`
	InProduction bool   `json:"in_production"`
}

type ControlRef struct {
	ControlName       string `json:"control_name"`
	BypassRequirement string `json:"bypass_requirement"`
	Effectiveness     string `json:"effectiveness"`
}

type Recommendation struct {
	Control  string `json:"control"`
	Type     string `json:"type"` // likelihood_reduction | impact_reduction
	Priority string `json:"priority"`
}

type Vulnerability struct {
	ID               string            `json:"id"`
	CVEID            string            `json:"cve_id"`
	Type             string            `json:"type"`
	Severity         string            `json:"severity"`
	CVSSScore        float64           `json:"cvss_score"`
	EPSSScore        float64           `json:"epss_score"`
	ExploitAvailable bool              `json:"exploit_available"`
	KnownExploited   bool              `json:"known_exploited"`
	FixAvailable     bool              `json:"fix_available"`
	CurrentVersion   string            `json:"current_version"`
	FixedVersion     string            `json:"fixed_version"`
	UpgradePath      string            `json:"upgrade_path"`
	Registry         string            `json:"registry"`
	Image            string            `json:"image"`
	AffectedServices []AffectedService `json:"affected_services"`
	AttackScenario   string            `json:"attack_scenario"`
	MITRE            []string          `json:"mitre"`
	Prerequisites    string            `json:"prerequisites"`
	ExistingControls []ControlRef      `json:"existing_controls"`
	Recommendations  []Recommendation  `json:"recommendations"`
	Status           string            `json:"status"`
	Discovered       string            `json:"discovered"`

	// computed by the risk engine (context/risk-methodology.md)
	RiskImpact     int    `json:"risk_impact"`
	RiskLikelihood int    `json:"risk_likelihood"`
	RiskScore      int    `json:"risk_score"`
	RiskBand       string `json:"risk_band"`
}

// ---------- findings / controls / images ----------

type Finding struct {
	ID              string `json:"id"`
	Severity        string `json:"severity"`
	Description     string `json:"description"`
	AffectedService string `json:"affected_service"`
	OwningPod       string `json:"owning_pod"`
	ServiceTier     string `json:"service_tier"`
	Type            string `json:"type"`
	Impact          int    `json:"impact"`
	Likelihood      int    `json:"likelihood"`
	Remediation     string `json:"remediation"`
	Discovered      string `json:"discovered"`
	Source          string `json:"source"`
}

type Control struct {
	ID                string   `json:"id"`
	DateApplied       string   `json:"date_applied"`
	Description       string   `json:"description"`
	ServicesProtected []string `json:"services_protected"`
	ControlType       string   `json:"control_type"`
	RiskReduction     string   `json:"risk_reduction"`
}

type Image struct {
	Name               string `json:"name"`
	Repository         string `json:"repository"`
	Tag                string `json:"tag"`
	Environment        string `json:"environment"`
	LastUpdated        string `json:"last_updated"`
	VulnerabilityCount int    `json:"vulnerability_count"`
	Classification     string `json:"classification"`
	ServiceID          string `json:"service_id"`
	SourceRegistry     string `json:"source_registry,omitempty"`
	UpdateFrequency    string `json:"update_frequency,omitempty"`
	AlternativeManaged string `json:"alternative_managed,omitempty"`
}

// ---------- MCP control plane ----------

type MCPServer struct {
	Server                 string   `json:"server"`
	Purpose                string   `json:"purpose"`
	Permissions            []string `json:"permissions"`
	Policy                 string   `json:"policy"` // read-only | controlled-write
	WriteAllowedOperations []string `json:"write_allowed_operations,omitempty"`
}

type MCPServerSummary struct {
	MCPServer
	RequestCount int     `json:"request_count"`
	ReadCount    int     `json:"read_count"`
	WriteCount   int     `json:"write_count"`
	BlockedCount int     `json:"blocked_count"`
	LastActivity *string `json:"last_activity"`
}

type AuditRecord struct {
	ID                    string   `json:"id"`
	Timestamp             string   `json:"timestamp"`
	Server                string   `json:"server"`
	Tool                  string   `json:"tool"`
	OperationType         string   `json:"operation_type"`
	Success               bool     `json:"success"`
	ErrorMessage          *string  `json:"error_message"`
	SensitiveDataDetected bool     `json:"sensitive_data_detected"`
	PIIDetected           bool     `json:"pii_detected"`
	MaskedFields          []string `json:"masked_fields"`
	RequestSummary        string   `json:"request_summary"`
}

type Alert struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"` // policy_violation|pii_egress|sensitive_egress|auth_failure|volume_anomaly|sla_breach|critical_exposure
	Severity  string `json:"severity"`
	Server    string `json:"server"`
	Tool      string `json:"tool"`
	Message   string `json:"message"`
}

// ---------- BIA analysis ----------

type Anomaly struct {
	Rule          string  `json:"rule"`
	Severity      string  `json:"severity"`
	Service       string  `json:"service"`
	ServiceRTO    float64 `json:"service_rto"`
	Dependency    string  `json:"dependency"`
	DependencyRTO float64 `json:"dependency_rto"`
	Message       string  `json:"message"`
}

type ProtectionRow struct {
	Service   string `json:"service"`
	OwningPod string `json:"owning_pod"`
	Tier      string `json:"tier"`
	Protected bool   `json:"protected"`
}

type ProtectionAudit struct {
	Total           int             `json:"total"`
	Protected       int             `json:"protected"`
	Unprotected     int             `json:"unprotected"`
	CoveragePercent float64         `json:"coverage_percent"`
	Services        []ProtectionRow `json:"services"`
	UnprotectedList []ProtectionRow `json:"unprotected_list"`
}

type Gap struct {
	Kind   string `json:"kind"` // missing_owner | unmapped_asset | incomplete_endpoint | orphan_website
	ID     string `json:"id"`
	Detail string `json:"detail"`
}

// ---------- attack surface management ----------

type TLSInfo struct {
	Expires    string   `json:"expires"` // YYYY-MM-DD
	Issuer     string   `json:"issuer"`
	Protocols  []string `json:"protocols"`
	MinVersion string   `json:"min_version"`
	HSTSMaxAge int      `json:"hsts_max_age"`
}

type HeadersInfo struct {
	StrictTransportSecurity string `json:"strict_transport_security"`
	ContentSecurityPolicy   string `json:"content_security_policy"`
	XContentTypeOptions     string `json:"x_content_type_options"`
	XFrameOptions           string `json:"x_frame_options"`
	ReferrerPolicy          string `json:"referrer_policy"`
	PermissionsPolicy       string `json:"permissions_policy"`
}

type Website struct {
	ID              string      `json:"id"`
	Domain          string      `json:"domain"`
	Product         string      `json:"product"`
	ServiceIDs      []string    `json:"service_ids"`
	InternetExposed bool        `json:"internet_exposed"`
	WAF             string      `json:"waf"` // aws-waf | cloudflare | none
	AuthType        string      `json:"auth_type"`
	AdminPanel      bool        `json:"admin_panel_exposed"`
	TLS             TLSInfo     `json:"tls"`
	Headers         HeadersInfo `json:"headers"`
	LastScanned     string      `json:"last_scanned"`
	Notes           string      `json:"notes"`
}

type Endpoint struct {
	ID              string `json:"id"`
	ServiceID       string `json:"service_id"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	InternetExposed bool   `json:"internet_exposed"`
	Auth            string `json:"auth"` // none | api_key | oauth2 | mtls | internal
	HandlesPII      bool   `json:"handles_pii"`
	RateLimited     bool   `json:"rate_limited"`
	InputValidation string `json:"input_validation"` // strong | basic | none
	Notes           string `json:"notes"`
	LastScanned     string `json:"last_scanned"`
}

type PortEntry struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Purpose string `json:"purpose"`
	Binding string `json:"binding"` // 0.0.0.0 or an internal CIDR
	Banner  string `json:"banner,omitempty"`
}

type IPAsset struct {
	IP              string      `json:"ip"`
	Name            string      `json:"name"`
	Type            string      `json:"type"` // alb | eip | nat | vpn | ec2
	ServiceID       string      `json:"service_id,omitempty"`
	Geo             string      `json:"geo"`
	ASN             string      `json:"asn"`
	Hosting         string      `json:"hosting"`
	InternetExposed bool        `json:"internet_exposed"`
	OpenPorts       []PortEntry `json:"open_ports"`
	LastScanned     string      `json:"last_scanned"`
}

type AttackEvent struct {
	Timestamp string `json:"timestamp"`
	Asset     string `json:"asset"`
	AssetType string `json:"asset_type"` // website | ip
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	Count     int    `json:"count"`
	Action    string `json:"action"` // blocked | monitored | allowed
	Source    string `json:"source_prefix"`
}

type ScanIssue struct {
	Asset     string `json:"asset"`
	AssetType string `json:"asset_type"` // website | endpoint | ip
	Code      string `json:"code"`
	Detail    string `json:"detail"`
	Weight    int    `json:"weight"` // likelihood contribution per methodology section 7
}

type ScanRecord struct {
	ID            string      `json:"id"`
	Timestamp     string      `json:"timestamp"`
	Trigger       string      `json:"trigger"` // manual | scheduled
	Type          string      `json:"type"`
	DurationMS    int64       `json:"duration_ms"`
	AssetsScanned int         `json:"assets_scanned"`
	IssuesFound   int         `json:"issues_found"`
	Issues        []ScanIssue `json:"issues"`
}

// ---------- SaaS application inventory (CTI matching target) ----------

type SaasInstance struct {
	Env     string `json:"env"`
	URL     string `json:"url"`
	Version string `json:"version,omitempty"`
	CPE     string `json:"cpe,omitempty"`
}

type SaasApp struct {
	ID                 string         `json:"id"`
	Vendor             string         `json:"vendor"`
	Product            string         `json:"product"`
	Deployment         string         `json:"deployment"`  // saas | self-hosted | hybrid
	Criticality        string         `json:"criticality"` // tier for impact mapping
	OwningSquad        string         `json:"owning_squad"`
	BusinessOwner      string         `json:"business_owner"`
	DataClassification string         `json:"data_classification"`
	SSOEnforced        bool           `json:"sso_enforced"`
	MFARequired        bool           `json:"mfa_required"`
	InternetExposed    bool           `json:"internet_exposed"`
	Aliases            []string       `json:"aliases,omitempty"`
	Instances          []SaasInstance `json:"instances"`
	Notes              string         `json:"notes,omitempty"`
}

// ---------- multi-cloud inventory landscape ----------

// Posture pillar keys (fixed vocabulary used by the seed and the analyzer).
const (
	PillarIAM        = "iam_least_privilege"
	PillarMFA        = "mfa_enforced"
	PillarEncryption = "encryption_at_rest"
	PillarLogging    = "centralized_logging"
	PillarBackup     = "backup_restore_tested"
	PillarNetwork    = "network_segmentation"
	PillarSecrets    = "secrets_management"
)

var Pillars = []string{PillarIAM, PillarMFA, PillarEncryption, PillarLogging, PillarBackup, PillarNetwork, PillarSecrets}

type CloudAccount struct {
	ID             string            `json:"id"`
	Provider       string            `json:"provider"` // aws | gcp | azure | onprem
	Name           string            `json:"name"`
	Env            string            `json:"env"`
	Criticality    string            `json:"criticality"` // tier
	Region         string            `json:"region"`
	Owner          string            `json:"owner"`
	AccountID      string            `json:"account_id,omitempty"`
	ProjectID      string            `json:"project_id,omitempty"`
	SubscriptionID string            `json:"subscription_id,omitempty"`
	AssetTag       string            `json:"asset_tag,omitempty"`
	KeyServices    []string          `json:"key_services"`
	Posture        map[string]string `json:"posture"` // pillar -> pass|partial|fail
	Notes          string            `json:"notes,omitempty"`
}
