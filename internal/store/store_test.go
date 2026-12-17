package store

import "testing"

func TestTreeOps(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, rel := range []string{"a", "a/b", "a/b/c", "ab", "x"} {
		if err := s.PatchProps("s", rel, Props{"{u}p": rel}, nil); err != nil {
			t.Fatal(err)
		}
	}
	s.PutChecksum("s", "a/b/c", Checksum{Size: 1, MtimeNs: 2, SHA1: "h"})
	if err := s.CopyTree("s", "a", "s", "m/n", true); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{"m/n": "a", "m/n/b": "a/b", "m/n/b/c": "a/b/c", "ab": "ab", "a": "", "a/b": ""} {
		p, _ := s.GetProps("s", rel)
		if p["{u}p"] != want {
			t.Errorf("%s: %q want %q", rel, p["{u}p"], want)
		}
	}
	if c, _ := s.GetChecksum("s", "m/n/b/c", 1, 2); c == nil || c.SHA1 != "h" {
		t.Error("checksum not moved")
	}
	if c, _ := s.GetChecksum("s", "m/n/b/c", 1, 3); c != nil {
		t.Error("stale checksum returned")
	}
	s.DeleteTree("s", "m")
	if p, _ := s.GetProps("s", "m/n/b"); p != nil {
		t.Error("delete tree")
	}
	if p, _ := s.GetProps("s", "ab"); p == nil {
		t.Error("sibling with common prefix deleted")
	}
	// share root as source and destination
	if err := s.CopyTree("s", "", "t", "dst", false); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.GetProps("t", "dst/ab"); p["{u}p"] != "ab" {
		t.Errorf("root copy: %v", p)
	}
	if got := rebase("x/y", "x", ""); got != "y" {
		t.Errorf("rebase to root: %q", got)
	}
}

func TestPatchRemove(t *testing.T) {
	s, _ := Open(t.TempDir())
	defer s.Close()
	s.PatchProps("s", "f", Props{"{u}a": "1", "{u}b": "2"}, nil)
	s.PatchProps("s", "f", nil, []string{"{u}a"})
	p, _ := s.GetProps("s", "f")
	if len(p) != 1 || p["{u}b"] != "2" {
		t.Fatal(p)
	}
	s.PatchProps("s", "f", nil, []string{"{u}b"})
	if p, _ := s.GetProps("s", "f"); p != nil {
		t.Fatal("empty props kept")
	}
}

func TestChecksumWriteBehind(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.PutChecksum("s", "d/f", Checksum{Size: 1, MtimeNs: 2, MD5: "m"})
	s.PutChecksum("s", "d/g", Checksum{Size: 1, MtimeNs: 2, MD5: "g"})
	if c, _ := s.GetChecksum("s", "d/f", 1, 2); c == nil || c.MD5 != "m" {
		t.Fatal("pending checksum not visible")
	}
	if err := s.DeleteTree("s", "d/f"); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.GetChecksum("s", "d/f", 1, 2); c != nil {
		t.Fatal("pending checksum survived delete")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if c, _ := s.GetChecksum("s", "d/g", 1, 2); c == nil || c.MD5 != "g" {
		t.Fatal("pending checksum lost on close")
	}
	if c, _ := s.GetChecksum("s", "d/f", 1, 2); c != nil {
		t.Fatal("deleted checksum came back")
	}
}
