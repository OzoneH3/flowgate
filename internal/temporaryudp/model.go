// Package temporaryudp defines the version 1 authenticated daemon protocol for
// temporary machine-wide UDP decisions. It carries no application credentials,
// socket cookies, packet data, verdicts or client assertions of eligibility.
package temporaryudp

const (
	Version               = 1
	Capability            = "temporary-udp-v1"
	WakeCapability        = "temporary-udp-wakeup-v1"
	AutoCapability        = "temporary-udp-auto-review-v1"
	InteractiveCapability = "temporary-udp-interactive-preview-v1"
	Prefix                = "temporary-udp-"
	DefaultDurationMS     = 120000
	MinDurationMS         = 1000
	MaxDurationMS         = 900000
	ReplyIdleMS           = 30000
	MaxPermissions        = 8
	MaxOutcomes           = 256
	PageSize              = 32
)

// Request is nested in the ordinary IPC envelope. Session, revision, attachment,
// sequence, epoch and CLOCK_BOOTTIME timestamps are canonical decimal strings.
// Confirm accepts only a daemon preview_token and explicit acknowledgements.
type Request struct {
	AutoID            string `json:"auto_id,omitempty"`
	Interactive       bool   `json:"interactive,omitempty"`
	Version           int    `json:"version"`
	Session           string `json:"session,omitempty"`
	Revision          string `json:"revision,omitempty"`
	AtNS              string `json:"at_ns,omitempty"`
	After             string `json:"after,omitempty"`
	ReviewID          string `json:"review_id,omitempty"`
	PermissionID      string `json:"permission_id,omitempty"`
	Epoch             string `json:"epoch,omitempty"`
	Interface         string `json:"interface,omitempty"`
	Attachment        string `json:"attachment,omitempty"`
	Zone              string `json:"zone,omitempty"`
	Policy            string `json:"policy,omitempty"`
	Port              uint16 `json:"port,omitempty"`
	Mode              string `json:"mode,omitempty"`
	FirstObservedPort bool   `json:"first_observed_port,omitempty"`
	Kind              string `json:"kind,omitempty"`
	Target            string `json:"target,omitempty"`
	Peer              string `json:"peer,omitempty"`
	Reply             string `json:"reply,omitempty"`
	DurationMS        uint32 `json:"duration_ms,omitempty"`
	Consent
}

// Consent is collected after preview. It must never be populated from the preview automatically.
type Consent struct {
	MachineAcknowledged    bool `json:"machine_acknowledged,omitempty"`
	HiddenRiskAcknowledged bool `json:"hidden_risk_acknowledged,omitempty"`
	ChangingAcknowledged   bool `json:"changing_acknowledged,omitempty"`
	FutureAcknowledged     bool `json:"future_acknowledged,omitempty"`
	DurationChosen         bool `json:"duration_chosen,omitempty"`
}

type Attachment struct {
	Network    string `json:"network"` // currently the administrator's enrolled interface name
	Interface  string `json:"interface"`
	Attachment string `json:"attachment"`
}

type Flow struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
	Reason string `json:"reason"`
}

// AutoReview enables questions only. It never gives a client or a packet
// authority to create an application rule, grant or return binding.
type AutoReview struct {
	Attachment
	ID     string `json:"auto_id"`
	Zone   string `json:"zone"`
	Policy string `json:"policy"`
	Mode   string `json:"mode"`
}
type Review struct {
	Automatic bool   `json:"automatic,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Attachment
	ID            string   `json:"review_id"`
	State         string   `json:"state"`
	Decision      string   `json:"decision"`
	Protocol      string   `json:"protocol"`
	Zone          string   `json:"zone"`
	Policy        string   `json:"policy"`
	Port          uint16   `json:"port"`
	Mode          string   `json:"mode"`
	CreatedNS     string   `json:"created_ns"`
	EndNS         string   `json:"end_ns"`
	FlowCount     int      `json:"flow_count"`
	Flows         []Flow   `json:"flows"`
	Peers         []string `json:"peers"`
	Retained      int      `json:"retained"`
	Original      string   `json:"original"`
	FirstCutoffNS string   `json:"first_cutoff_ns"`
	RetryRequired bool     `json:"retry_required"`
	Actions       []string `json:"actions"`
}

type Scope struct {
	Attachment
	Policy      string `json:"policy"`
	Protocol    string `json:"protocol"`
	Zone        string `json:"zone"`
	Target      string `json:"target"`
	Peer        string `json:"peer,omitempty"`
	Port        uint16 `json:"port"`
	Reply       string `json:"reply"`
	ReplyIdleMS uint32 `json:"reply_idle_ms"`
	DurationMS  uint32 `json:"duration_ms"`
	MachineWide bool   `json:"machine_wide"`
}

type Permission struct {
	Scope
	ID       string `json:"permission_id"`
	Epoch    string `json:"epoch"`
	ReviewID string `json:"review_id,omitempty"`
	StartNS  string `json:"start_ns"`
	EndNS    string `json:"end_ns"`
}

type Preview struct {
	Kind          string   `json:"kind"`
	ReviewID      string   `json:"review_id,omitempty"`
	Scope         Scope    `json:"scope"`
	ExpiresNS     string   `json:"expires_ns"`
	Requires      []string `json:"requires"`
	Warnings      []string `json:"warnings"`
	Notice        string   `json:"notice"`
	Original      string   `json:"original"`
	FirstCutoffNS string   `json:"first_cutoff_ns"`
	Retained      int      `json:"retained"`
	RetryRequired bool     `json:"retry_required"`
	Future        string   `json:"future"`
}

// Receipt records the decision as submitted even after expiration or End.
// Current authority is represented solely by Response.Permissions.
type Receipt struct {
	Code       string      `json:"code"`
	AtNS       string      `json:"at_ns"`
	Reason     string      `json:"reason,omitempty"`
	ReviewID   string      `json:"review_id,omitempty"`
	Permission *Permission `json:"permission,omitempty"`
}

type Outcome struct {
	Direction    string `json:"direction,omitempty"`
	Sequence     string `json:"sequence"`
	AtNS         string `json:"at_ns"`
	Code         string `json:"code"`
	Reason       string `json:"reason,omitempty"`
	ReviewID     string `json:"review_id,omitempty"`
	PermissionID string `json:"permission_id,omitempty"`
	Epoch        string `json:"epoch,omitempty"`
	ItemID       string `json:"item_id,omitempty"`
}

type Response struct {
	AutoReview   *AutoReview  `json:"auto_review,omitempty"`
	Features     *Features    `json:"features,omitempty"`
	Inspection   *Review      `json:"inspection,omitempty"`
	Version      int          `json:"version"`
	Supported    bool         `json:"supported"`
	Authorized   bool         `json:"authorized"`
	Available    bool         `json:"available"`
	State        string       `json:"state"`
	Reason       string       `json:"reason,omitempty"`
	Actions      []string     `json:"actions"`
	Session      string       `json:"session,omitempty"`
	Revision     string       `json:"revision,omitempty"`
	AtNS         string       `json:"at_ns,omitempty"`
	Sequence     string       `json:"sequence,omitempty"`
	Attachments  []Attachment `json:"attachments,omitempty"`
	Review       *Review      `json:"review,omitempty"`
	Permissions  []Permission `json:"permissions"`
	Preview      *Preview     `json:"preview,omitempty"`
	Receipt      *Receipt     `json:"receipt,omitempty"`
	Notification *Outcome     `json:"notification,omitempty"`
	Outcomes     []Outcome    `json:"outcomes,omitempty"`
	Next         string       `json:"next,omitempty"`
	Gap          bool         `json:"gap,omitempty"`
	More         bool         `json:"more,omitempty"`
}

// Principal is supplied by the authenticated IPC server, never decoded from JSON.
type Principal struct {
	UID        uint32
	Generation string
	Ready      bool
}

type Result struct {
	Response
	Token     string
	Replayed  bool
	ErrorCode string
	Wait      <-chan struct{}
}

// Controller serializes preview, confirmation, revocation and enforcement state.
// Wait signals are hints. The caller re-reads the snapshot after a wake.
type Controller interface {
	TemporaryUDP(op string, q Request, token string, operator Principal) Result
}

// Features describes the whole compiled policy surface. Available, actions
// and attachments describe what this particular operator can use now.
type Features struct {
	InteractivePreviewMS int      `json:"interactive_preview_ms,omitempty"`
	AutoCooldownMS       int      `json:"auto_cooldown_ms,omitempty"`
	Protocol             string   `json:"protocol"`
	Reply                string   `json:"reply"`
	DefaultDecision      string   `json:"default_decision"`
	MachineWide          bool     `json:"machine_wide"`
	Policies             []string `json:"policies"`
	Zones                []string `json:"zones"`
	Targets              []string `json:"targets"`
	WatchModes           []string `json:"watch_modes"`
	MaxFlows             int      `json:"max_flows"`
	MaxPermissions       int      `json:"max_permissions"`
	WatchDurationMS      int      `json:"watch_duration_ms"`
	PreviewLifetimeMS    int      `json:"preview_lifetime_ms"`
	DefaultDurationMS    int      `json:"default_duration_ms"`
	MinDurationMS        int      `json:"min_duration_ms"`
	MaxDurationMS        int      `json:"max_duration_ms"`
	ReplyIdleMS          int      `json:"reply_idle_ms"`
	OutcomeLimit         int      `json:"outcome_limit"`
}

const (
	MaxFlows             = 32
	WatchDurationMS      = 120000
	PreviewLifetimeMS    = 3000
	InteractivePreviewMS = 30000
	AutoCooldownMS       = 30000
)

func Capabilities() *Features {
	return &Features{InteractivePreviewMS: InteractivePreviewMS, AutoCooldownMS: AutoCooldownMS, Protocol: "udp4", Reply: "same-socket", DefaultDecision: "block", MachineWide: true,
		Policies: []string{"positive-clearance", "informed"}, Zones: []string{"local", "internet"},
		Targets: []string{"exact", "one-port"}, WatchModes: []string{"retained", "retry-only"},
		MaxFlows: MaxFlows, MaxPermissions: MaxPermissions, WatchDurationMS: WatchDurationMS, PreviewLifetimeMS: PreviewLifetimeMS,
		DefaultDurationMS: DefaultDurationMS, MinDurationMS: MinDurationMS, MaxDurationMS: MaxDurationMS, ReplyIdleMS: ReplyIdleMS, OutcomeLimit: MaxOutcomes}
}
