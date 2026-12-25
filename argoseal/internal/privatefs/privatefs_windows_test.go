//go:build windows

package privatefs

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// expectedPrivateSIDs returns the principals that must be present in a
// privatefs DACL in the current process: SYSTEM, Administrators, the current
// user, and every distinct restricted SID held by this (possibly restricted)
// token. On an ordinary user token the restricted list is empty.
func expectedPrivateSIDs(t *testing.T) []string {
	t.Helper()
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	userSID := user.User.Sid.String()
	if userSID == "" {
		t.Fatal("current user SID is empty")
	}
	restricted, err := restrictedSIDs(token)
	if err != nil {
		t.Fatalf("restrictedSIDs: %v", err)
	}
	seen := map[string]struct{}{
		sidSystem:         {},
		sidAdministrators: {},
		userSID:           {},
	}
	out := []string{sidSystem, sidAdministrators, userSID}
	for _, sid := range restricted {
		if isBroadPrincipalSID(sid) {
			continue
		}
		if _, ok := seen[sid]; ok {
			continue
		}
		seen[sid] = struct{}{}
		out = append(out, sid)
	}
	return out
}

func daclSIDs(t *testing.T, path string) (sids map[string]int, protected bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("read security descriptor control: %v", err)
	}
	protected = control&windows.SE_DACL_PROTECTED != 0
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("extract DACL: %v", err)
	}
	if dacl == nil {
		t.Fatalf("%q has a NULL DACL", path)
	}
	sids = make(map[string]int)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d): %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%q ACE %d has type %d, want ACCESS_ALLOWED", path, i, ace.Header.AceType)
		}
		// ACCESS_ALLOWED_ACE stores its SID inline immediately after Mask.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		s := sid.String()
		if s == "" {
			t.Fatalf("%q ACE %d has an empty SID string", path, i)
		}
		sids[s]++
	}
	return sids, protected
}

func assertPrivateDACL(t *testing.T, label, path string, expected []string, wantProtected bool) {
	t.Helper()
	actual, protected := daclSIDs(t, path)
	if wantProtected && !protected {
		t.Errorf("%s: DACL is not protected", label)
	}
	if len(actual) != len(expected) {
		t.Errorf("%s: distinct SID count = %d (%v), want %d (%v)", label, len(actual), actual, len(expected), expected)
	}
	for _, sid := range expected {
		if actual[sid] != 1 {
			t.Errorf("%s: expected exactly one allow ACE for %q, got %d; actual=%v", label, sid, actual[sid], actual)
		}
	}
	// Explicitly assert that broad principals are absent. Exact-set equality
	// above already covers this, but naming them makes the regression intent
	// obvious and catches a future helper that changes the expected set.
	for name, sid := range map[string]string{
		"Everyone":            "S-1-1-0",
		"BUILTIN\\Users":      "S-1-5-32-545",
		"Authenticated Users": "S-1-5-11",
		"ANONYMOUS LOGON":     "S-1-5-7",
		"INTERACTIVE":         "S-1-5-4",
		"NETWORK":             "S-1-5-2",
		"LOCAL SERVICE":       "S-1-5-19",
		"NETWORK SERVICE":     "S-1-5-20",
	} {
		if _, ok := actual[sid]; ok {
			t.Errorf("%s: DACL contains broad principal %s (%s): %v", label, name, sid, actual)
		}
	}
}

func TestWindowsPrivateDACLAtCreationAndInheritance(t *testing.T) {
	expected := expectedPrivateSIDs(t)
	parent := t.TempDir()
	dir, err := CreateTempDir(parent, "argoseal-acl-dir-")
	if err != nil {
		t.Fatalf("CreateTempDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	f, filePath, err := CreateTempFile(parent, "argoseal-acl-file-")
	if err != nil {
		t.Fatalf("CreateTempFile: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(filePath) }()

	assertPrivateDACL(t, "staging directory", dir, expected, true)
	assertPrivateDACL(t, "staging file", filePath, expected, true)

	// The current process must be able to create children, rename and delete,
	// even when it is a restricted token (the restricted SIDs are in the DACL).
	child := filepath.Join(dir, "child.txt")
	if err := os.WriteFile(child, []byte("child of private staging"), 0600); err != nil {
		t.Fatalf("create child in staging directory: %v", err)
	}
	assertPrivateDACL(t, "inherited child file", child, expected, false)
	renamed := filepath.Join(dir, "renamed.txt")
	if err := os.Rename(child, renamed); err != nil {
		t.Fatalf("rename child in staging directory: %v", err)
	}
	if err := os.Remove(renamed); err != nil {
		t.Fatalf("remove child in staging directory: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove staging directory: %v", err)
	}
	if err := os.Remove(filePath); err != nil {
		t.Fatalf("remove staging file: %v", err)
	}
}

func TestWindowsPrivateDACLIsNotInheritedFromBroadParent(t *testing.T) {
	expected := expectedPrivateSIDs(t)
	parent := t.TempDir()
	// Grant Everyone read access to the parent so ordinary children inherit a
	// broad ACE. Without a protected explicit DACL, the staging objects would
	// inherit that ACE too.
	everyone, err := windows.StringToSid("S-1-1-0")
	if err != nil {
		t.Skipf("cannot build Everyone SID: %v", err)
	}
	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}
	// Merge with the parent's existing DACL so the test process retains write
	// access to its own temp directory.
	oldSD, err := windows.GetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Skipf("cannot read parent DACL: %v", err)
	}
	oldDACL, _, err := oldSD.DACL()
	if err != nil {
		t.Skipf("cannot extract parent DACL: %v", err)
	}
	acl, err := windows.ACLFromEntries(entries, oldDACL)
	if err != nil {
		t.Skipf("cannot build broad parent DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Skipf("cannot install broad parent DACL for the probe: %v", err)
	}
	parentSIDs, _ := daclSIDs(t, parent)
	if parentSIDs["S-1-1-0"] == 0 {
		t.Skipf("broad parent ACE was not installed: %v", parentSIDs)
	}

	// A staging object must still carry exactly the private SIDs and not
	// inherit the parent's Everyone ACE.
	dir, err := CreateTempDir(parent, "argoseal-acl-broad-")
	if err != nil {
		t.Fatalf("CreateTempDir under broad parent: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	assertPrivateDACL(t, "staging directory under broad parent", dir, expected, true)
	f, filePath, err := CreateTempFile(parent, "argoseal-acl-broad-file-")
	if err != nil {
		t.Fatalf("CreateTempFile under broad parent: %v", err)
	}
	_ = f.Close()
	defer func() { _ = os.Remove(filePath) }()
	assertPrivateDACL(t, "staging file under broad parent", filePath, expected, true)

	// A child of the staging directory inherits only the private SIDs and never
	// the parent's Everyone ACE.
	child := filepath.Join(dir, "child.txt")
	if err := os.WriteFile(child, []byte("inherited"), 0600); err != nil {
		t.Fatalf("create child under broad parent's staging: %v", err)
	}
	assertPrivateDACL(t, "inherited child under broad parent", child, expected, false)
}
