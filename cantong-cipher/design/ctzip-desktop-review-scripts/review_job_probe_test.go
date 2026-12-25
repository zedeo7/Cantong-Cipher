//go:build windows && ctzip_desktop

package main

// Review-only overlay test. It is not part of the product package on disk.
import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func reviewAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func reviewReadPIDs(t *testing.T, path string) []int {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil {
			var out []int
			for _, s := range strings.Fields(string(b)) {
				n, e := strconv.Atoi(s)
				if e == nil {
					out = append(out, n)
				}
			}
			if len(out) == 2 {
				return out
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("fake browser did not write two PIDs to %s", path)
	return nil
}

func TestReviewDesktopJobKillsOwnChildOnly(t *testing.T) {
	py, err := exec.LookPath("python")
	if err != nil {
		t.Skip("no python helper available")
	}
	dir := t.TempDir()
	goFile := filepath.Join(dir, "go")
	helper := filepath.Join(dir, "helper.py")
	script := "import os,sys,time,subprocess\n" +
		"go,pidfile=sys.argv[1],sys.argv[2]\n" +
		"deadline=time.time()+8\n" +
		"while not os.path.exists(go) and time.time()<deadline: time.sleep(0.01)\n" +
		"child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n" +
		"open(pidfile,'w').write(str(os.getpid())+' '+str(child.pid))\n" +
		"time.sleep(0.35)\n"
	if err := os.WriteFile(helper, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	// Unrelated process: must remain alive after the fake browser's job closes.
	other := exec.Command(py, "-c", "import time; time.sleep(60)")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	pidfile := filepath.Join(dir, "pids.txt")
	proc, err := startDesktopBrowser(py, []string{helper, goFile, pidfile})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goFile, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	pids := reviewReadPIDs(t, pidfile)
	if !reviewAlive(pids[0]) || !reviewAlive(pids[1]) {
		t.Fatalf("helper/child not alive before wait: %v", pids)
	}
	waitErr := proc.Wait()
	if waitErr != nil {
		t.Fatalf("helper should exit normally: %v", waitErr)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && (reviewAlive(pids[0]) || reviewAlive(pids[1])) {
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("helper=%d child=%d unrelated=%d wait=%v", pids[0], pids[1], other.Process.Pid, waitErr)
	if reviewAlive(pids[0]) {
		t.Errorf("fake browser parent still alive: %d", pids[0])
	}
	if reviewAlive(pids[1]) {
		t.Errorf("fake browser child survived KILL_ON_JOB_CLOSE: %d", pids[1])
	}
	if !reviewAlive(other.Process.Pid) {
		t.Errorf("unrelated process was killed: %d", other.Process.Pid)
	}
	_ = fmt.Sprintf
}

func TestReviewDesktopJobKillPath(t *testing.T) {
	py, err := exec.LookPath("python")
	if err != nil {
		t.Skip("no python helper available")
	}
	dir := t.TempDir()
	goFile := filepath.Join(dir, "go")
	helper := filepath.Join(dir, "helper.py")
	script := "import os,sys,time,subprocess\n" +
		"go,pidfile=sys.argv[1],sys.argv[2]\n" +
		"deadline=time.time()+8\n" +
		"while not os.path.exists(go) and time.time()<deadline: time.sleep(0.01)\n" +
		"child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n" +
		"open(pidfile,'w').write(str(os.getpid())+' '+str(child.pid))\n" +
		"time.sleep(60)\n"
	if err := os.WriteFile(helper, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	pidfile := filepath.Join(dir, "pids.txt")
	proc, err := startDesktopBrowser(py, []string{helper, goFile, pidfile})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goFile, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	pids := reviewReadPIDs(t, pidfile)
	// TerminateJobObject may kill the process before Process.Kill runs; on this
	// host the trailing TerminateProcess then reports Access is denied even
	// though the process tree is already being terminated. The production
	// caller intentionally ignores Kill's return (desktop_windows.go:222).
	if err := proc.Kill(); err != nil {
		t.Logf("Kill returned after job termination: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("Wait did not return after Kill")
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && (reviewAlive(pids[0]) || reviewAlive(pids[1])) {
		time.Sleep(50 * time.Millisecond)
	}
	if reviewAlive(pids[0]) || reviewAlive(pids[1]) {
		t.Errorf("Kill left helper/child alive: %v", pids)
	}
}
