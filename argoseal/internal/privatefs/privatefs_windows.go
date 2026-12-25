//go:build windows

package privatefs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	randomSuffixBytes = 8
	maxCreateAttempts = 64
)

// randomSuffix returns a fresh random suffix. crypto/rand failure aborts the
// operation; there is no time-based or predictable fallback.
func randomSuffix() (string, error) {
	var b [randomSuffixBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("privatefs: crypto/rand failed while naming a staging object: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// broadPrincipalSIDs are universal/well-known principals that ordinary users
// and other processes hold. They must never be added to a private DACL just
// because a restricted token happens to list them in TokenRestrictedSids:
// adding Everyone, for example, would make staging readable by every account
// and would defeat the purpose of the protected ACL. The DSH-style restricted
// token does list Everyone alongside its actual capability SIDs, so filtering
// here is required for the "no broad principals" guarantee.
var broadPrincipalSIDs = map[string]struct{}{
	"S-1-1-0":      {}, // Everyone
	"S-1-2-0":      {}, // LOCAL
	"S-1-5-1":      {}, // Dialup
	"S-1-5-2":      {}, // Network
	"S-1-5-3":      {}, // Batch
	"S-1-5-4":      {}, // Interactive
	"S-1-5-6":      {}, // Service
	"S-1-5-7":      {}, // Anonymous Logon
	"S-1-5-11":     {}, // Authenticated Users
	"S-1-5-14":     {}, // Remote Interactive Logon
	"S-1-5-15":     {}, // This Organization
	"S-1-5-19":     {}, // Local Service
	"S-1-5-20":     {}, // Network Service
	"S-1-5-32-545": {}, // BUILTIN\Users
	"S-1-5-32-546": {}, // BUILTIN\Guests
	"S-1-5-32-547": {}, // BUILTIN\Power Users
	"S-1-5-32-554": {}, // Pre-Windows 2000 Compatible Access
	"S-1-5-32-555": {}, // Remote Desktop Users
	"S-1-5-32-562": {}, // Distributed COM Users
}

func isBroadPrincipalSID(sid string) bool {
	_, broad := broadPrincipalSIDs[sid]
	return broad
}

// restrictedSIDs returns the SIDs in the current token's restricted-SID list.
// A normal (non-restricted) logon token has none and therefore yields a nil
// slice. Some sandboxed/restricted tokens perform a second access check against
// these SIDs; if an object's DACL omits them, even the creating process is
// denied access once it uses the path again. Failure to determine the list is
// returned as an error rather than silently producing an unusable DACL.
func restrictedSIDs(token windows.Token) ([]string, error) {
	var needed uint32
	err := windows.GetTokenInformation(token, windows.TokenRestrictedSids, nil, 0, &needed)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			// No restricted-SID information exists for this token.
			return nil, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && !errors.Is(err, windows.ERROR_BAD_LENGTH) {
			return nil, fmt.Errorf("privatefs: query restricted SIDs size: %w", err)
		}
	}
	if needed == 0 {
		return nil, nil
	}
	wordSize := int(unsafe.Sizeof(uintptr(0)))
	// The buffer must be aligned for windows.Tokengroups, so allocate pointer
	// words rather than a bare byte slice.
	for attempt := 0; attempt < 3; attempt++ {
		words := (int(needed) + wordSize - 1) / wordSize
		if words < 1 {
			words = 1
		}
		buf := make([]uintptr, words)
		retLen := uint32(0)
		err = windows.GetTokenInformation(
			token,
			windows.TokenRestrictedSids,
			(*byte)(unsafe.Pointer(&buf[0])),
			uint32(len(buf)*wordSize),
			&retLen,
		)
		if err != nil {
			if (errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || errors.Is(err, windows.ERROR_BAD_LENGTH)) && retLen > needed {
				needed = retLen
				continue
			}
			return nil, fmt.Errorf("privatefs: query restricted SIDs: %w", err)
		}
		if retLen == 0 {
			return nil, nil
		}
		if int(retLen) > len(buf)*wordSize {
			return nil, errors.New("privatefs: restricted SID data exceeds returned buffer")
		}
		groups := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
		all := groups.AllGroups()
		out := make([]string, 0, len(all))
		for _, group := range all {
			if group.Sid == nil {
				continue
			}
			sid := group.Sid.String()
			if sid == "" {
				return nil, errors.New("privatefs: could not format a restricted SID")
			}
			out = append(out, sid)
		}
		return out, nil
	}
	return nil, errors.New("privatefs: restricted SID list changed while it was being read")
}

// privateSecurityAttributes builds a protected DACL granting full access to
// SYSTEM, the Administrators group and the current user SID, with object and
// container inheritance so children created under a staging directory keep the
// same restriction. It never falls back to inherited/default security.
//
// Restricted tokens (for example a sandbox token) can have an additional
// second access check against the token's TokenRestrictedSids. Those SIDs are
// a property of the current process token, not an environment allowlist: on a
// normal user token the list is empty and the DACL is exactly the three
// principals above. When present, each distinct restricted SID is also granted
// full access so the current process and processes sharing the same restricted
// token can complete staging creation, rename, cleanup and writes; other
// ordinary users do not possess these capability SIDs and remain denied.
func privateSecurityAttributes() (*windows.SecurityAttributes, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, fmt.Errorf("privatefs: open current process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("privatefs: query current user SID: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return nil, errors.New("privatefs: current process token has no user SID")
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return nil, errors.New("privatefs: could not format current user SID")
	}
	restricted, err := restrictedSIDs(token)
	if err != nil {
		return nil, err
	}
	// Deduplicate by actual SID. Well-known SYSTEM and Administrators SIDs are
	// already represented by the SY/BA aliases; the current user SID is also
	// represented explicitly.
	seen := map[string]struct{}{
		sidSystem:         {},
		sidAdministrators: {},
		sid:               {},
	}
	var extra []string
	for _, restrictedSID := range restricted {
		if isBroadPrincipalSID(restrictedSID) {
			// Never reintroduce a universal/broad principal. The remaining
			// restricted SIDs are the token-scoped capability/logon-session
			// SIDs that the current process needs to reach its own staging.
			continue
		}
		if _, duplicate := seen[restrictedSID]; duplicate {
			continue
		}
		seen[restrictedSID] = struct{}{}
		extra = append(extra, restrictedSID)
	}
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")"
	for _, extraSID := range extra {
		sddl += "(A;OICI;FA;;;" + extraSID + ")"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("privatefs: build private security descriptor: %w", err)
	}
	if sd == nil {
		return nil, errors.New("privatefs: private security descriptor is nil")
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}, nil
}

func isCollision(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS)
}

// CreateTempFile creates a new file in parent whose name starts with prefix,
// using CREATE_NEW, no sharing and an explicit protected DACL passed at
// creation time. The returned file owns the handle. It returns the open file
// and its path.
func CreateTempFile(parent, prefix string) (*os.File, string, error) {
	parent, err := validateCommon(parent, prefix)
	if err != nil {
		return nil, "", err
	}
	sa, err := privateSecurityAttributes()
	if err != nil {
		return nil, "", err
	}
	for attempt := 0; attempt < maxCreateAttempts; attempt++ {
		suffix, err := randomSuffix()
		if err != nil {
			return nil, "", err
		}
		full := filepath.Join(parent, prefix+suffix)
		pathp, err := windows.UTF16PtrFromString(full)
		if err != nil {
			return nil, "", fmt.Errorf("privatefs: encode temporary file path: %w", err)
		}
		h, err := windows.CreateFile(
			pathp,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, // exclusive: no sharing with any other open
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		runtime.KeepAlive(sa)
		if err == nil {
			f := os.NewFile(uintptr(h), full)
			if f == nil {
				_ = windows.CloseHandle(h)
				return nil, "", errors.New("privatefs: wrap private temporary file handle")
			}
			return f, full, nil
		}
		if isCollision(err) {
			continue
		}
		return nil, "", fmt.Errorf("privatefs: create temporary file with private DACL: %w", err)
	}
	return nil, "", fmt.Errorf("privatefs: could not allocate a unique temporary file name after %d attempts", maxCreateAttempts)
}

// CreateTempDir creates a new directory in parent whose name starts with
// prefix, using Windows CreateDirectory with the same explicit protected DACL
// at creation time. Children created in the directory inherit those ACEs.
func CreateTempDir(parent, prefix string) (string, error) {
	parent, err := validateCommon(parent, prefix)
	if err != nil {
		return "", err
	}
	sa, err := privateSecurityAttributes()
	if err != nil {
		return "", err
	}
	for attempt := 0; attempt < maxCreateAttempts; attempt++ {
		suffix, err := randomSuffix()
		if err != nil {
			return "", err
		}
		full := filepath.Join(parent, prefix+suffix)
		pathp, err := windows.UTF16PtrFromString(full)
		if err != nil {
			return "", fmt.Errorf("privatefs: encode temporary directory path: %w", err)
		}
		err = windows.CreateDirectory(pathp, sa)
		runtime.KeepAlive(sa)
		if err == nil {
			return full, nil
		}
		if isCollision(err) {
			continue
		}
		return "", fmt.Errorf("privatefs: create temporary directory with private DACL: %w", err)
	}
	return "", fmt.Errorf("privatefs: could not allocate a unique temporary directory name after %d attempts", maxCreateAttempts)
}
