// Package model holds the result types shared by probes, engine, store, PDF and UI.
package model

import "time"

// Env describes the machine and connection a scan ran on.
type Env struct {
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	Interface string   `json:"interface"`
	LinkType  string   `json:"link_type"` // Wi-Fi, Ethernet, Unknown
	LocalIP   string   `json:"local_ip"`
	Gateway   string   `json:"gateway"`
	PublicIP  string   `json:"public_ip"`
	PublicIP6 string   `json:"public_ip6"`
	Medium    string   `json:"medium"` // fiber, coax, dsl, wireless or ""
	ASN       uint32   `json:"asn"`
	ISP       string   `json:"isp"`
	SSIDs     []string `json:"ssids,omitempty"` // every SSID seen, so reports can mask them
	Offline   bool     `json:"offline"`         // the internet could not be reached
}

// Metric is one measured value. ID keys into benchmarks.json.
type Metric struct {
	ID      string  `json:"id"`
	Label   string  `json:"label,omitempty"` // overrides the dictionary label
	Value   float64 `json:"value"`
	Token   string  `json:"token,omitempty"` // for enum metrics
	Display string  `json:"display"`
	Status  string  `json:"status,omitempty"` // set by the engine
	Normal  string  `json:"normal,omitempty"` // set by the engine
}

// Table is raw evidence for the technical appendix.
type Table struct {
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	// Grades, parallel to Rows, say how to judge each cell.
	Grades [][]Grade `json:"grades,omitempty"`
}

// Grade is the verdict on one table cell; empty if the cell is not judged.
type Grade struct {
	ID     string `json:"id,omitempty"` // metric in benchmarks.json
	Status string `json:"status,omitempty"`
	Normal string `json:"normal,omitempty"`
}

// Section is the result of one diagnostic module.
type Section struct {
	Key     string      `json:"key"`
	Metrics []Metric    `json:"metrics"`
	Tables  []Table     `json:"tables,omitempty"`
	Notes   []string    `json:"notes,omitempty"`
	Skipped []string    `json:"skipped,omitempty"` // checks that could not run, and why
	Status  string      `json:"status,omitempty"`
	Host    *HostReport `json:"host,omitempty"` // host_security only
	// Timeline is the watchdog history, watchdog only.
	Timeline *Timeline `json:"timeline,omitempty"`
}

// Add appends a numeric metric.
func (s *Section) Add(id string, v float64, display string) {
	s.Metrics = append(s.Metrics, Metric{ID: id, Value: v, Display: display})
}

// AddToken appends an enum metric.
func (s *Section) AddToken(id, token, display string) {
	s.Metrics = append(s.Metrics, Metric{ID: id, Token: token, Display: display})
}

// Skip records a check that could not run.
func (s *Section) Skip(reason string) { s.Skipped = append(s.Skipped, reason) }

// Issue is a prioritised plain-English fix.
type Issue struct {
	MetricID string   `json:"metric_id"`
	Section  string   `json:"section"`
	Severity string   `json:"severity"` // bad or fair
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Steps    []string `json:"steps"`
	Priority int      `json:"priority"`
}

// Scan is one full or partial diagnostic run.
type Scan struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Seconds  float64   `json:"seconds"`
	Env      Env       `json:"env"`
	Sections []Section `json:"sections"`
	Issues   []Issue   `json:"issues"`
	Verdict  string    `json:"verdict"` // HEALTHY, NEEDS ATTENTION, PROBLEM FOUND
}

// Section returns the section with key, or nil.
func (s *Scan) Section(key string) *Section {
	for i := range s.Sections {
		if s.Sections[i].Key == key {
			return &s.Sections[i]
		}
	}
	return nil
}

// RoomTest is one stop on the Wi-Fi walk-through.
type RoomTest struct {
	Time   time.Time `json:"time"`
	Room   string    `json:"room"`
	RSSI   float64   `json:"rssi"` // 0 = not available
	Link   float64   `json:"link_mbps"`
	Ping   float64   `json:"ping_ms"`
	Loss   float64   `json:"loss_pct"`
	Down   float64   `json:"down_mbps"`
	Source string    `json:"source"`
}

// Outage is a watchdog event.
type Outage struct {
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"` // zero while ongoing
	Hop    string    `json:"hop"`
	Target string    `json:"target"`
}

// Span is a period the watchdog was running.
type Span struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Spike is a run of consecutive watchdog samples with very high latency.
type Spike struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Hop     string    `json:"hop"`
	PeakMS  float64   `json:"peak_ms"`
	Samples int       `json:"samples"`
}

// Timeline is the monitored history of one 24-hour window. Time outside every
// span was not monitored and says nothing about stability.
type Timeline struct {
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Watched []Span    `json:"watched"`
	Outages []Outage  `json:"outages"` // newest first
	Spikes  []Spike   `json:"spikes"`  // newest first
}

// DeviceSpeed is a result from the /speed page.
type DeviceSpeed struct {
	Time    time.Time `json:"time"`
	IP      string    `json:"ip"`
	Name    string    `json:"name"`
	LANDown float64   `json:"lan_down"`
	LANUp   float64   `json:"lan_up"`
	NetDown float64   `json:"net_down"`
	NetUp   float64   `json:"net_up"`
}

// Verdicts of the host security rules.
const (
	Normal     = "normal"
	Review     = "review"
	Suspicious = "suspicious"
)

// HostSocket is a listening port or a connection of this computer.
type HostSocket struct {
	Proto       string   `json:"proto"`
	LocalIP     string   `json:"local_ip"`
	LocalPort   int      `json:"local_port"`
	RemoteIP    string   `json:"remote_ip,omitempty"`
	RemotePort  int      `json:"remote_port,omitempty"`
	Listen      bool     `json:"listen,omitempty"`
	Exposed     bool     `json:"exposed,omitempty"` // reachable from other devices
	Name        string   `json:"name,omitempty"`    // DNS name of the remote address
	NameUnknown bool     `json:"-"`                 // the name lookup got no answer
	ASN         uint32   `json:"asn,omitempty"`
	Owner       string   `json:"owner,omitempty"`
	Level       string   `json:"level"`
	Reasons     []string `json:"reasons,omitempty"` // codes in benchmarks.json
}

// HostProcess is one program with network sockets.
type HostProcess struct {
	PID     int     `json:"pid"` // 0 = hidden from this user
	Name    string  `json:"name"`
	Path    string  `json:"path,omitempty"`
	User    string  `json:"user,omitempty"`
	Self    bool    `json:"self,omitempty"` // NetPulse
	DownKBs float64 `json:"down_kbs"`
	UpKBs   float64 `json:"up_kbs"`
	// HighUploads counts consecutive samples above the upload limit.
	HighUploads int          `json:"high_uploads,omitempty"`
	Level       string       `json:"level"`
	Reasons     []string     `json:"reasons,omitempty"`
	Ports       []HostSocket `json:"ports"`
	Conns       []HostSocket `json:"conns"`
}

// HostReport is the state of this computer's sockets at one moment.
type HostReport struct {
	Time      time.Time     `json:"time"`
	Processes []HostProcess `json:"processes"`
	Rates     bool          `json:"rates"` // speeds were measured
	RateNote  string        `json:"rate_note,omitempty"`
	Resolved  bool          `json:"resolved"` // reverse DNS could be asked
	Notes     []string      `json:"notes,omitempty"`
}
