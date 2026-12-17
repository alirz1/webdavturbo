// Package config loads and validates the WebDAV Turbo YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// Durability modes for uploads.
const (
	DurabilityBatch  = "batch"  // group commit: one syncfs per volume every BatchInterval
	DurabilityStrict = "strict" // fsync every file before answering
	DurabilityNone   = "none"   // leave flushing to the OS
)

// Junk file policies for macOS metadata files (._*, .DS_Store).
const (
	JunkAllow = "allow"
	JunkHide  = "hide"
)

// Config is the root of the configuration file.
type Config struct {
	Listen      Listen      `yaml:"listen"`
	DataDir     string      `yaml:"data_dir"`
	Auth        Auth        `yaml:"auth"`
	Shares      []Share     `yaml:"shares"`
	Users       []User      `yaml:"users"`
	Limits      Limits      `yaml:"limits"`
	Durability  Durability  `yaml:"durability"`
	Logging     Logging     `yaml:"logging"`
	Compat      Compat      `yaml:"compat"`
	Checksums   []string    `yaml:"checksums"`
	Compression Compression `yaml:"compression"`

	// AutoShares is set when a share with no path was expanded into the
	// shared folders found on the volumes (see ExpandAutoShares).
	AutoShares bool `yaml:"-"`
}

// Listen holds network settings. A port of 0 disables that listener.
type Listen struct {
	Address   string `yaml:"address"`
	HTTPPort  int    `yaml:"http_port"`
	HTTPSPort int    `yaml:"https_port"`
	TLSCert   string `yaml:"tls_cert"`
	TLSKey    string `yaml:"tls_key"`
	// TrustProxy makes the server honour X-Forwarded-For / X-Forwarded-Proto
	// from these proxy addresses (for example DSM's reverse proxy on 127.0.0.1).
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// Auth controls how credentials are verified.
type Auth struct {
	Realm string `yaml:"realm"`
	// DSM enables verifying DSM account passwords through the local DSM login API.
	DSM    bool   `yaml:"dsm"`
	DSMURL string `yaml:"dsm_url"`
	// DSMSession is the session name sent to SYNO.API.Auth.
	DSMSession string `yaml:"dsm_session"`
	// CacheTTL is how long a verified credential is remembered, so that slow
	// password hashes are not recomputed for every request.
	CacheTTL Duration `yaml:"cache_ttl"`
	// StaleTTL is how long after CacheTTL a remembered credential is still
	// accepted while it is re-checked in the background, so that the first
	// request after an idle period does not wait for a DSM login. A changed
	// password is noticed by that re-check. Negative disables it.
	StaleTTL Duration `yaml:"stale_ttl"`
	// InsecureBasic controls Basic auth over plain HTTP: "never", "lan" (only
	// from loopback and private network addresses, the default) or "always".
	InsecureBasic string `yaml:"insecure_basic"`
	// LANNetworks adds networks (CIDR) treated as local, e.g. a WireGuard
	// subnet that does not use private address space.
	LANNetworks []string `yaml:"lan_networks"`
	// MaxFailures and LockoutDuration control per-user/IP brute-force lockout.
	MaxFailures     int      `yaml:"max_failures"`
	LockoutDuration Duration `yaml:"lockout_duration"`
}

// Share maps a URL prefix to a directory. A share with no path stands for
// every shared folder WebDAV Turbo can open on the DSM volumes; each one is
// published under its own name with this entry's settings.
type Share struct {
	Name          string     `yaml:"name"`
	Path          string     `yaml:"path"`
	ReadOnly      bool       `yaml:"read_only"`
	Anonymous     bool       `yaml:"anonymous"` // anonymous read-only access
	Access        Access     `yaml:"access"`
	DepthInfinity *bool      `yaml:"depth_infinity"`
	RecycleBin    *bool      `yaml:"recycle_bin"`
	Durability    string     `yaml:"durability"`
	JunkFiles     string     `yaml:"junk_files"`
	RateLimit     *RateLimit `yaml:"rate_limit"`
}

// Access lists who may read or write a share. Entries starting with "@" name groups.
type Access struct {
	RW []string `yaml:"rw"`
	RO []string `yaml:"ro"`
}

// User is a locally defined account (app password).
type User struct {
	Name         string     `yaml:"name"`
	PasswordHash string     `yaml:"password_hash"`
	ReadOnly     bool       `yaml:"read_only"`
	Shares       []string   `yaml:"shares"` // optional: restrict this app password to these shares
	RateLimit    *RateLimit `yaml:"rate_limit"`
}

// RateLimit in bytes per second; 0 means unlimited.
type RateLimit struct {
	Upload   ByteSize `yaml:"upload"`
	Download ByteSize `yaml:"download"`
}

// Limits protect the server from expensive requests.
type Limits struct {
	MaxXMLBody            ByteSize             `yaml:"max_xml_body"`
	PropfindMaxEntries    int                  `yaml:"propfind_max_entries"`
	PropfindMaxDuration   Duration             `yaml:"propfind_max_duration"`
	MaxTreeStreamsPerUser int                  `yaml:"max_tree_streams_per_user"`
	LockMaxTimeout        Duration             `yaml:"lock_max_timeout"`
	LockDefaultTimeout    Duration             `yaml:"lock_default_timeout"`
	WalkWorkers           int                  `yaml:"walk_workers"`
	GroupRateLimits       map[string]RateLimit `yaml:"group_rate_limits"`
}

// Durability configures how uploads reach stable storage.
type Durability struct {
	Mode          string   `yaml:"mode"`
	BatchInterval Duration `yaml:"batch_interval"`
}

// Logging configures logs.
type Logging struct {
	Level       string `yaml:"level"`
	TransferLog string `yaml:"transfer_log"`
	// TransferLogReads also logs GET requests (writes are always logged when enabled).
	TransferLogReads bool `yaml:"transfer_log_reads"`
}

// Compat holds client compatibility switches.
type Compat struct {
	JunkFiles string `yaml:"junk_files"`
}

// Compression controls response compression of listings.
type Compression struct {
	Enabled *bool `yaml:"enabled"`
}

// Duration is a time.Duration that unmarshals from strings like "10m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML writes the duration as a string such as "10m0s".
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// D returns the value as time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// ByteSize unmarshals from plain numbers or strings like "10MiB", "100MB".
type ByteSize int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := ParseByteSize(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = ByteSize(v)
	return nil
}

// MarshalYAML writes the size with a binary unit when exact, e.g. "10MiB".
func (b ByteSize) MarshalYAML() (any, error) { return FormatByteSize(int64(b)), nil }

// FormatByteSize renders n with the largest exact binary unit.
func FormatByteSize(n int64) string {
	for _, u := range []struct {
		s string
		m int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}} {
		if n != 0 && n%u.m == 0 {
			return fmt.Sprintf("%d%s", n/u.m, u.s)
		}
	}
	return fmt.Sprint(n)
}

// ParseRaw decodes a configuration without defaults or validation, for editing.
func ParseRaw(data []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return c, nil
}

// ParseByteSize parses sizes such as "512", "64KiB", "10MB", "1.5GiB".
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	units := []struct {
		suffix string
		mult   float64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
		{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12},
		{"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1},
	}
	mult := 1.0
	num := s
	for _, u := range units {
		if strings.HasSuffix(strings.ToUpper(s), strings.ToUpper(u.suffix)) {
			mult = u.mult
			num = strings.TrimSpace(s[:len(s)-len(u.suffix)])
			break
		}
	}
	var f float64
	if _, err := fmt.Sscanf(num, "%g", &f); err != nil || f < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return int64(f * mult), nil
}

// Load reads, defaults and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes configuration bytes. Unknown keys are errors.
func Parse(data []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.ExpandAutoShares(); err != nil {
		return nil, err
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// VolumeGlob matches the DSM volumes searched for shared folders.
var VolumeGlob = "/volume[0-9]*"

// ExpandAutoShares replaces a share entry with an empty path by one share per
// shared folder found under VolumeGlob that WebDAV Turbo can read. Folders that
// another entry already publishes (same name or same path) are left to that
// entry. A name used on two volumes gets the volume as a suffix ("music-volume2").
func (c *Config) ExpandAutoShares() error {
	auto := -1
	for i, s := range c.Shares {
		if s.Path == "" {
			if auto >= 0 {
				return fmt.Errorf("config: only one share may leave path empty (all shared folders)")
			}
			auto = i
		}
	}
	if auto < 0 {
		return nil
	}
	tmpl := c.Shares[auto]
	names, paths := map[string]bool{}, map[string]bool{}
	for i, s := range c.Shares {
		if i != auto {
			names[strings.ToLower(s.Name)] = true
			paths[filepath.Clean(s.Path)] = true
		}
	}
	var found []Share
	for _, f := range SharedFolders() {
		if !f.Readable || paths[f.Path] {
			continue
		}
		name := f.Name
		if names[strings.ToLower(name)] {
			if c.hasShareNamed(name, auto) {
				continue // an explicit entry publishes this name
			}
			name += "-" + filepath.Base(filepath.Dir(f.Path))
			if names[strings.ToLower(name)] {
				continue
			}
		}
		names[strings.ToLower(name)] = true
		s := tmpl.clone()
		s.Name, s.Path = name, f.Path
		found = append(found, s)
	}
	out := make([]Share, 0, len(c.Shares)-1+len(found))
	out = append(out, c.Shares[:auto]...)
	out = append(out, found...)
	out = append(out, c.Shares[auto+1:]...)
	c.Shares = out
	c.AutoShares = true
	if len(c.Shares) == 0 {
		return fmt.Errorf("config: no shared folder on %s is readable by WebDAV Turbo; give sc-webdavturbo permission in Control Panel > Shared Folder > Edit > Permissions > System internal user", VolumeGlob)
	}
	return nil
}

func (c *Config) hasShareNamed(name string, skip int) bool {
	for i, s := range c.Shares {
		if i != skip && strings.EqualFold(s.Name, name) {
			return true
		}
	}
	return false
}

func (s Share) clone() Share {
	s.Access.RW = slices.Clone(s.Access.RW)
	s.Access.RO = slices.Clone(s.Access.RO)
	if s.DepthInfinity != nil {
		s.DepthInfinity = boolPtr(*s.DepthInfinity)
	}
	if s.RecycleBin != nil {
		s.RecycleBin = boolPtr(*s.RecycleBin)
	}
	if s.RateLimit != nil {
		r := *s.RateLimit
		s.RateLimit = &r
	}
	return s
}

// Folder is a shared folder found on a volume.
type Folder struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Readable bool   `json:"accessible"`
	Writable bool   `json:"writable"`
}

// SharedFolders lists the top-level folders of the DSM volumes, skipping
// DSM's internal ones (@appstore, #recycle, .hidden, lost+found), sorted by
// volume and name.
func SharedFolders() []Folder {
	vols, _ := filepath.Glob(VolumeGlob)
	sort.Slice(vols, func(i, j int) bool { return volNum(vols[i]) < volNum(vols[j]) })
	var out []Folder
	for _, v := range vols {
		ents, err := os.ReadDir(v)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if n == "" || strings.ContainsAny(n[:1], "@#.") || n == "lost+found" {
				continue
			}
			p := filepath.Join(v, n)
			fi, err := os.Stat(p) // follows links, like the server does
			if err != nil || !fi.IsDir() {
				continue
			}
			f := Folder{Name: n, Path: p}
			f.Readable = unix.Access(p, unix.R_OK|unix.X_OK) == nil
			f.Writable = unix.Access(p, unix.W_OK|unix.X_OK) == nil
			out = append(out, f)
		}
	}
	return out
}

func volNum(v string) int {
	n, _ := strconv.Atoi(strings.TrimLeft(filepath.Base(v), "volume"))
	return n
}

func boolPtr(b bool) *bool { return &b }

func (c *Config) applyDefaults() {
	if c.Listen.HTTPPort == 0 && c.Listen.HTTPSPort == 0 {
		c.Listen.HTTPPort = 5015
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.Auth.Realm == "" {
		c.Auth.Realm = "WebDAV Turbo"
	}
	if c.Auth.DSMURL == "" {
		c.Auth.DSMURL = "http://127.0.0.1:5000"
	}
	if c.Auth.InsecureBasic == "" {
		c.Auth.InsecureBasic = "lan"
	}
	if c.Auth.DSMSession == "" {
		c.Auth.DSMSession = "WebDAV Turbo"
	}
	if c.Auth.CacheTTL == 0 {
		c.Auth.CacheTTL = Duration(10 * time.Minute)
	}
	if c.Auth.StaleTTL == 0 {
		c.Auth.StaleTTL = Duration(12 * time.Hour)
	} else if c.Auth.StaleTTL < 0 {
		c.Auth.StaleTTL = 0
	}
	if c.Auth.MaxFailures == 0 {
		c.Auth.MaxFailures = 10
	}
	if c.Auth.LockoutDuration == 0 {
		c.Auth.LockoutDuration = Duration(15 * time.Minute)
	}
	if c.Limits.MaxXMLBody == 0 {
		c.Limits.MaxXMLBody = 1 << 20
	}
	if c.Limits.PropfindMaxEntries == 0 {
		c.Limits.PropfindMaxEntries = 1_000_000
	}
	if c.Limits.PropfindMaxDuration == 0 {
		c.Limits.PropfindMaxDuration = Duration(10 * time.Minute)
	}
	if c.Limits.MaxTreeStreamsPerUser == 0 {
		c.Limits.MaxTreeStreamsPerUser = 4
	}
	if c.Limits.LockMaxTimeout == 0 {
		c.Limits.LockMaxTimeout = Duration(time.Hour)
	}
	if c.Limits.LockDefaultTimeout == 0 {
		c.Limits.LockDefaultTimeout = Duration(10 * time.Minute)
	}
	if c.Durability.Mode == "" {
		c.Durability.Mode = DurabilityBatch
	}
	if c.Durability.BatchInterval == 0 {
		c.Durability.BatchInterval = Duration(time.Second)
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Compat.JunkFiles == "" {
		c.Compat.JunkFiles = JunkAllow
	}
	if c.Checksums == nil {
		c.Checksums = []string{"sha1", "md5"}
	}
	if c.Compression.Enabled == nil {
		c.Compression.Enabled = boolPtr(true)
	}
	for i := range c.Shares {
		s := &c.Shares[i]
		if s.DepthInfinity == nil {
			s.DepthInfinity = boolPtr(true)
		}
		if s.RecycleBin == nil {
			s.RecycleBin = boolPtr(true)
		}
		if s.Durability == "" {
			s.Durability = c.Durability.Mode
		}
		if s.JunkFiles == "" {
			s.JunkFiles = c.Compat.JunkFiles
		}
	}
}

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if c.Listen.Address != "" && net.ParseIP(c.Listen.Address) == nil {
		add("listen.address %q is not an IP address", c.Listen.Address)
	}
	for _, p := range []struct {
		name string
		v    int
	}{{"http_port", c.Listen.HTTPPort}, {"https_port", c.Listen.HTTPSPort}} {
		if p.v < 0 || p.v > 65535 {
			add("listen.%s %d out of range", p.name, p.v)
		}
	}
	if c.Listen.HTTPPort != 0 && c.Listen.HTTPPort == c.Listen.HTTPSPort {
		add("listen.http_port and listen.https_port must differ")
	}
	if c.Listen.HTTPSPort != 0 && c.Listen.TLSCert != "auto" && (c.Listen.TLSCert == "" || c.Listen.TLSKey == "") {
		add("listen.https_port needs listen.tls_cert and listen.tls_key (or tls_cert: auto)")
	}
	for _, n := range c.Auth.LANNetworks {
		if _, _, err := net.ParseCIDR(n); err != nil {
			add("auth.lan_networks: %q is not a CIDR", n)
		}
	}
	switch c.Auth.InsecureBasic {
	case "never", "lan", "always":
	default:
		add("auth.insecure_basic %q must be never, lan or always", c.Auth.InsecureBasic)
	}
	for _, p := range c.Listen.TrustedProxies {
		if net.ParseIP(p) == nil {
			if _, _, err := net.ParseCIDR(p); err != nil {
				add("listen.trusted_proxies: %q is not an IP or CIDR", p)
			}
		}
	}
	if len(c.Shares) == 0 {
		add("at least one share is required")
	}
	seen := map[string]bool{}
	for i, s := range c.Shares {
		if s.Name == "" || strings.ContainsAny(s.Name, "/\\\x00") || s.Name == "." || s.Name == ".." || strings.HasPrefix(s.Name, ".") {
			add("shares[%d].name %q is invalid", i, s.Name)
		}
		if seen[strings.ToLower(s.Name)] {
			add("shares[%d].name %q is duplicated", i, s.Name)
		}
		seen[strings.ToLower(s.Name)] = true
		if !filepath.IsAbs(s.Path) {
			add("shares[%d].path %q must be absolute", i, s.Path)
		}
		switch s.Durability {
		case DurabilityBatch, DurabilityStrict, DurabilityNone:
		default:
			add("shares[%d].durability %q must be batch, strict or none", i, s.Durability)
		}
		switch s.JunkFiles {
		case JunkAllow, JunkHide:
		default:
			add("shares[%d].junk_files %q must be allow or hide", i, s.JunkFiles)
		}
	}
	users := map[string]bool{}
	for i, u := range c.Users {
		if u.Name == "" || strings.ContainsAny(u.Name, ":\x00") {
			add("users[%d].name %q is invalid", i, u.Name)
		}
		if users[u.Name] {
			add("users[%d].name %q is duplicated", i, u.Name)
		}
		users[u.Name] = true
		if !strings.HasPrefix(u.PasswordHash, "$2") {
			add("users[%d].password_hash must be a bcrypt hash (use 'webdavturbo hash-password')", i)
		}
	}
	if len(c.Users) == 0 && !c.Auth.DSM && !anyAnonymous(c.Shares) {
		add("no way to log in: add users, enable auth.dsm, or make a share anonymous")
	}
	switch c.Durability.Mode {
	case DurabilityBatch, DurabilityStrict, DurabilityNone:
	default:
		add("durability.mode %q must be batch, strict or none", c.Durability.Mode)
	}
	if c.Durability.BatchInterval.D() < time.Millisecond || c.Durability.BatchInterval.D() > 5*time.Second {
		add("durability.batch_interval must be between 1ms and 5s")
	}
	for _, h := range c.Checksums {
		if h != "sha1" && h != "md5" {
			add("checksums: unsupported algorithm %q (sha1, md5)", h)
		}
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level %q must be debug, info, warn or error", c.Logging.Level)
	}
	if c.Limits.LockMaxTimeout.D() < time.Minute {
		add("limits.lock_max_timeout must be at least 1m")
	}
	if c.Limits.WalkWorkers < 0 || c.Limits.WalkWorkers > 256 {
		add("limits.walk_workers must be between 0 (auto) and 256")
	}
	if len(errs) > 0 {
		return fmt.Errorf("config: %s", strings.Join(errs, "; "))
	}
	return nil
}

func anyAnonymous(s []Share) bool {
	for _, x := range s {
		if x.Anonymous {
			return true
		}
	}
	return false
}
