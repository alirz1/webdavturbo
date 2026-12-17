package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const minimal = `
shares:
  - name: data
    path: /volume1/data
    access: {rw: ["@administrators"]}
auth:
  dsm: true
`

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen.HTTPPort != 5015 || c.Durability.Mode != DurabilityBatch || c.Durability.BatchInterval.D() != time.Second {
		t.Fatalf("defaults: %+v", c)
	}
	if !*c.Shares[0].DepthInfinity || !*c.Shares[0].RecycleBin || c.Shares[0].Durability != DurabilityBatch {
		t.Fatal("share defaults")
	}
	if c.Auth.InsecureBasic != "lan" || len(c.Checksums) != 2 {
		t.Fatal("auth/checksum defaults")
	}
}

func TestValidation(t *testing.T) {
	bad := map[string]string{
		"unknown key":   minimal + "bogus: 1\n",
		"relative path": strings.Replace(minimal, "/volume1/data", "data", 1),
		"no login":      strings.Replace(minimal, "dsm: true", "dsm: false", 1),
		"port range":    minimal + "listen: {http_port: 70000}\n",
		"same ports":    minimal + "listen: {http_port: 5015, https_port: 5015, tls_cert: auto}\n",
		"https no cert": minimal + "listen: {https_port: 5016}\n",
		"plain hash":    minimal + "users: [{name: a, password_hash: secret}]\n",
		"durability":    minimal + "durability: {mode: fast}\n",
		"bad cidr":      strings.Replace(minimal, "dsm: true", "dsm: true\n  lan_networks: [10.0.0.1]", 1),
		"dup share":     minimal + "  - {name: DATA, path: /x}\n",
	}
	for name, y := range bad {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(minimal + "listen: {http_port: 8080, https_port: 8443, tls_cert: auto}\n")); err != nil {
		t.Fatal(err)
	}
}

func TestByteSize(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "512": 512, "64KiB": 65536, "10MB": 10e6, "1.5GiB": 1610612736, "2m": 2 << 20} {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	if _, err := ParseByteSize("-1"); err == nil {
		t.Error("negative accepted")
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	src := []byte("shares:\n  - name: a\n    path: /tmp\n    rate_limit: {upload: 10MiB, download: 1500}\nauth: {dsm: true, cache_ttl: 90s}\n")
	raw, err := ParseRaw(src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if c.Shares[0].RateLimit.Upload != 10<<20 || c.Shares[0].RateLimit.Download != 1500 || c.Auth.CacheTTL.D() != 90*time.Second {
		t.Fatalf("round trip lost values:\n%s", out)
	}
}

func TestExpandAutoShares(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"volume1/photo", "volume1/music", "volume1/@appstore", "volume1/#recycle", "volume1/.x", "volume2/music", "volume2/docs", "volume10/z", "volume1/noaccess"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(root, "volume1", "file"), nil, 0o644)
	if os.Getuid() != 0 {
		os.Chmod(filepath.Join(root, "volume1/noaccess"), 0)
	}
	old := VolumeGlob
	VolumeGlob = filepath.Join(root, "volume[0-9]*")
	defer func() { VolumeGlob = old }()

	c, err := Parse([]byte(`
auth: {dsm: true}
shares:
  - name: Docs
    path: /srv/docs
  - access: {rw: ["@administrators"]}
    read_only: true
    depth_infinity: false
`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range c.Shares {
		got = append(got, s.Name+"="+strings.TrimPrefix(s.Path, root))
		if s.Name != "Docs" && (!s.ReadOnly || *s.DepthInfinity || s.Access.RW[0] != "@administrators") {
			t.Fatalf("settings not copied: %+v", s)
		}
	}
	want := "Docs=/srv/docs music=/volume1/music photo=/volume1/photo music-volume2=/volume2/music z=/volume10/z"
	if os.Getuid() != 0 {
		// noaccess is unreadable, so it is skipped
	} else {
		want = "Docs=/srv/docs music=/volume1/music noaccess=/volume1/noaccess photo=/volume1/photo music-volume2=/volume2/music z=/volume10/z"
	}
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
	if !c.AutoShares {
		t.Fatal("AutoShares not set")
	}
	c.Shares[1].Access.RW[0] = "x"
	if c.Shares[2].Access.RW[0] != "@administrators" {
		t.Fatal("expanded shares share slices")
	}

	if _, err := Parse([]byte("auth: {dsm: true}\nshares: [{name: a}, {name: b}]\n")); err == nil || !strings.Contains(err.Error(), "only one share") {
		t.Fatalf("two auto entries: %v", err)
	}
	VolumeGlob = filepath.Join(root, "none*")
	if _, err := Parse([]byte("auth: {dsm: true}\nshares: [{name: a}]\n")); err == nil || !strings.Contains(err.Error(), "no shared folder") {
		t.Fatalf("nothing found: %v", err)
	}
}
