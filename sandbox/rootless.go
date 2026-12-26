package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// childPath is the fixed PATH used inside the sandbox.
	childPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

	// Per-run resource ceilings enforced via RLIMIT in the rootless inner
	// helper. The outer UID is unique per run, so RLIMIT_NPROC is effectively
	// per run. RLIMIT_AS is intentionally not set: Chromium/Playwright reserve
	// large virtual address spaces that do not reflect real memory use.
	defaultNProc  uint64 = 256
	defaultNoFile uint64 = 1024
	defaultFSize  uint64 = 512 << 20
	maxSessionErr        = 64 << 10
)

// sandboxError carries the HTTP status that the runner should return for a
// setup/validation failure.
type sandboxError struct {
	code int
	msg  string
}

func (e *sandboxError) Error() string { return e.msg }

func apiErr(code int, msg string) error { return &sandboxError{code: code, msg: msg} }

// preparedRun owns everything allocated for one exec or stdio session: the
// unique outer UID/task GID, per-run loopback forwarders, iptables rules, the
// host run directory (rootfs/script/CA) and any partial setup on failure.
type preparedRun struct {
	r       *Runner
	grant   Grant
	uid     int
	gid     int
	workDir string
	runDir  string
	caPath  string

	proxyFwd      *proxyForwarder
	apiFwd        *toolAPIForwarder
	proxyPort     int
	apiPort       int
	directCIDRs   []string
	loopbackPorts []int

	rulesAttempted bool
	cleanupOnce    sync.Once
}

func sandboxHostname(runID string) string {
	if len(runID) >= 12 {
		return "artex-" + runID[len(runID)-12:]
	}
	return "artex-" + runID
}

// prepareRun allocates the per-run isolation resources. It never consumes or
// stores credentials in the child environment: tokens live only in the
// forwarder objects in runner memory.
func (r *Runner) prepareRun(grant Grant, workDir string, directCIDRs []string, loopbackPorts []int) (*preparedRun, error) {
	if r == nil || r.ipt == nil {
		return nil, apiErr(500, "sandbox isolation unavailable")
	}
	uid, gid, err := r.allocRunIDs(grant.TaskID)
	if err != nil {
		return nil, apiErr(429, err.Error())
	}
	directCIDRs = normalizeDirectCIDRs(directCIDRs)
	normalizedPorts, portErr := normalizeLoopbackPorts(loopbackPorts)
	if portErr != nil {
		r.releaseUID(uid)
		return nil, apiErr(400, portErr.Error())
	}
	p := &preparedRun{r: r, grant: grant, uid: uid, gid: gid, workDir: workDir, directCIDRs: directCIDRs, loopbackPorts: normalizedPorts}
	ok := false
	defer func() {
		if !ok {
			p.cleanup()
		}
	}()

	if strings.TrimSpace(grant.CAPEM) == "" {
		return nil, apiErr(403, "sandbox proxy CA missing")
	}
	block, _ := pem.Decode([]byte(grant.CAPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, apiErr(403, "invalid sandbox CA grant")
	}

	proxyFwd, err := newProxyForwarder(r.cfg.EgressSocket, grant.ProxyToken)
	if err != nil {
		return nil, apiErr(503, "sandbox proxy forwarder unavailable")
	}
	p.proxyFwd = proxyFwd
	p.proxyPort = proxyFwd.Port()

	if strings.TrimSpace(grant.ToolToken) != "" {
		apiFwd, err := newToolAPIForwarder(r.cfg.ArtexAPIURL, grant.ToolToken)
		if err != nil {
			return nil, apiErr(503, "sandbox toolchain broker unavailable")
		}
		p.apiFwd = apiFwd
		p.apiPort = apiFwd.Port()
	}

	p.rulesAttempted = true
	if err := r.ipt.addRun(uid, p.proxyPort, p.apiPort, p.directCIDRs, p.loopbackPorts); err != nil {
		return nil, apiErr(500, "sandbox isolation setup failed")
	}

	runDir := filepath.Join("/tmp", "artex-run-"+grant.RunID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		return nil, apiErr(500, "sandbox runtime dir setup failed")
	}
	p.runDir = runDir
	if err := os.Chown(runDir, uid, gid); err != nil {
		return nil, apiErr(500, "sandbox runtime dir setup failed")
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return nil, apiErr(500, "sandbox runtime dir setup failed")
	}

	caPath := filepath.Join(runDir, "ca.pem")
	if err := writeFileExclusive(caPath, []byte(grant.CAPEM), 0o400, uid, gid); err != nil {
		return nil, apiErr(500, "sandbox CA setup failed")
	}
	p.caPath = caPath

	isoRoot, err := r.isolationRoot(workDir)
	if err != nil {
		return nil, apiErr(403, err.Error())
	}
	if err := prepareWorkDir(isoRoot, gid); err != nil {
		return nil, apiErr(500, "sandbox workdir setup failed")
	}
	ok = true
	return p, nil
}

// cleanup kills every process with the run's outer UID, removes iptables
// rules (keeping the UID reserved if rule removal fails), closes forwarders
// and removes the host run directory. Safe to call multiple times.
func (p *preparedRun) cleanup() {
	if p == nil {
		return
	}
	p.cleanupOnce.Do(func() {
		if p.uid > 0 {
			killUID(p.uid)
			if p.rulesAttempted {
				if err := p.r.ipt.removeRun(p.uid, p.proxyPort, p.apiPort, p.directCIDRs, p.loopbackPorts); err != nil {
					log.Printf("[sandbox] WARN keeping uid=%d reserved after rule cleanup failure: %v", p.uid, err)
				} else {
					p.r.releaseUID(p.uid)
				}
			} else {
				p.r.releaseUID(p.uid)
			}
		}
		if p.proxyFwd != nil {
			p.proxyFwd.Close()
		}
		if p.apiFwd != nil {
			p.apiFwd.Close()
		}
		if p.runDir != "" {
			_ = os.RemoveAll(p.runDir)
		}
	})
}

func (p *preparedRun) writeScript(body string) (string, error) {
	path := filepath.Join(p.runDir, "cmd.sh")
	if err := writeFileExclusive(path, []byte(body), 0o400, p.uid, p.gid); err != nil {
		return "", err
	}
	return path, nil
}

func (p *preparedRun) makeHelperConfig(scriptPath string, argv, childEnv []string, timeout time.Duration) helperConfig {
	return helperConfig{
		RunID:      p.grant.RunID,
		OuterUID:   p.uid,
		OuterGID:   p.gid,
		Workspace:  p.workDir,
		RunDir:     p.runDir,
		ScriptPath: scriptPath,
		CAPath:     p.caPath,
		Argv:       append([]string(nil), argv...),
		Env:        append([]string(nil), childEnv...),
		Hostname:   sandboxHostname(p.grant.RunID),
		TimeoutMS:  int(timeout / time.Millisecond),
		NProc:      defaultNProc,
		NoFile:     defaultNoFile,
		FSize:      defaultFSize,
	}
}

// startRootless spawns this binary as `_sandbox-launcher` under the unique
// outer UID/GID; the launcher creates the per-run user/PID/mount/IPC/UTS
// namespaces and the inner helper pivots into the private rootfs.
func startRootless(cfg helperConfig, stdin io.Reader, stdout, stderr io.Writer) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, helperLauncherArg)
	cmd.Env = []string{helperEnvCfg + "=" + string(raw), "PATH=" + childPath}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(cfg.OuterUID),
			Gid:    uint32(cfg.OuterGID),
			Groups: []uint32{uint32(cfg.OuterGID)},
		},
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// resolveArgv turns the session request command into an absolute argv. Bare
// names are looked up in the fixed child PATH; relative paths with a slash
// are resolved against /workspace (the exact bind of the run's WorkingDir).
func resolveArgv(argv []string, workDir string) ([]string, error) {
	_ = workDir
	if len(argv) == 0 || argv[0] == "" || strings.ContainsRune(argv[0], 0) {
		return nil, errors.New("invalid command")
	}
	arg0 := argv[0]
	var resolved string
	if strings.Contains(arg0, "/") {
		if filepath.IsAbs(arg0) {
			resolved = filepath.Clean(arg0)
		} else {
			resolved = filepath.Clean(filepath.Join("/workspace", arg0))
		}
		if resolved == "/" {
			return nil, errors.New("invalid command")
		}
	} else {
		for _, dir := range strings.Split(childPath, ":") {
			cand := filepath.Join(dir, arg0)
			st, err := os.Stat(cand)
			if err == nil && !st.IsDir() && st.Mode().Perm()&0o111 != 0 {
				resolved = cand
				break
			}
		}
		if resolved == "" {
			return nil, fmt.Errorf("command not found: %s", arg0)
		}
	}
	out := append([]string(nil), argv...)
	out[0] = resolved
	return out, nil
}

// runRootlessExec runs one command through the rootless engine and reaps all
// processes of the run UID on timeout/cancel/exit.
func runRootlessExec(ctx context.Context, in ExecRequest, p *preparedRun, timeout time.Duration, childEnv []string, scriptPath string) ExecResult {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	argv := []string{shell, "/tmp/cmd.sh"}
	cfg := p.makeHelperConfig(scriptPath, argv, childEnv, timeout)
	lb := &limitedBuffer{limit: maxOutputBytes}
	var stdin io.Reader
	if len(in.Stdin) > 0 {
		stdin = bytes.NewReader(in.Stdin)
	}
	cmd, err := startRootless(cfg, stdin, lb, lb)
	if err != nil {
		log.Printf("[sandbox] start command failed (uid=%d): %v", p.uid, err)
		return ExecResult{ExitCode: -1, Error: "start failed"}
	}
	pid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var res ExecResult
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		res.TimedOut = true
		killTree(pid, p.uid)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("process did not exit after kill")
		}
	case <-ctx.Done():
		res.Canceled = true
		killTree(pid, p.uid)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("process did not exit after cancel")
		}
	}
	// Always kill setsid/double-fork residue with the run's outer UID.
	killUID(p.uid)
	waitUIDGone(p.uid, 1*time.Second)

	out := lb.String()
	if lb.truncated {
		out += "\n[output truncated by sandbox]\n"
	}
	res.Output = out
	res.Truncated = lb.truncated
	if waitErr == nil {
		res.ExitCode = 0
	} else {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
			if !res.TimedOut && !res.Canceled {
				res.Error = "command failed"
			}
		}
	}
	return res
}

// normalizeDirectCIDRs validates/canonicalizes raw destination prefixes from
// the trusted server. Invalid, duplicate or abusive lists fail the run setup
// (handled in iptables addRun); this helper only trims/dedups for tracking.
func normalizeDirectCIDRs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// selfTestRootless boots one minimal /bin/true run through the full rootless
// helper/namespace/rootfs/seccomp path at sidecar startup. It fails closed at
// boot if the host/kernel/AppArmor/seccomp deployment cannot support Option A,
// so deploy smoke detects a broken sandbox before serving any agent command.
func (r *Runner) selfTestRootless() error {
	if r == nil {
		return errors.New("nil runner")
	}
	uid, gid, err := r.allocRunIDs(1)
	if err != nil {
		return err
	}
	defer func() {
		r.mu.Lock()
		delete(r.usedUIDs, uid)
		delete(r.taskGIDs, 1)
		delete(r.usedGIDs, gid)
		r.mu.Unlock()
	}()
	runID := fmt.Sprintf("%032x", uint64(time.Now().UnixNano()))
	runDir := filepath.Join("/tmp", "artex-run-"+runID)
	if err := os.Mkdir(runDir, 0o700); err != nil {
		return fmt.Errorf("create selftest dir: %w", err)
	}
	defer os.RemoveAll(runDir)
	if err := os.Chown(runDir, uid, gid); err != nil {
		return fmt.Errorf("chown selftest dir: %w", err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return fmt.Errorf("chmod selftest dir: %w", err)
	}
	ws := filepath.Join(runDir, "ws")
	if err := os.Mkdir(ws, 0o700); err != nil {
		return fmt.Errorf("create selftest workspace: %w", err)
	}
	if err := os.Chown(ws, uid, gid); err != nil {
		return fmt.Errorf("chown selftest workspace: %w", err)
	}
	if err := os.Chmod(ws, 0o700); err != nil {
		return fmt.Errorf("chmod selftest workspace: %w", err)
	}
	cfg := helperConfig{
		RunID: runID, OuterUID: uid, OuterGID: gid, Workspace: ws, RunDir: runDir,
		Argv: []string{"/bin/true"}, Env: []string{"PATH=" + childPath},
		Hostname: sandboxHostname(runID), TimeoutMS: 15000,
		NProc: defaultNProc, NoFile: defaultNoFile, FSize: defaultFSize,
	}
	out := &limitedBuffer{limit: 16 << 10}
	cmd, err := startRootless(cfg, nil, out, out)
	if err != nil {
		return fmt.Errorf("start selftest: %w", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-time.After(20 * time.Second):
		killTree(cmd.Process.Pid, uid)
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
		waitErr = errors.New("selftest timed out")
	}
	killUID(uid)
	waitUIDGone(uid, time.Second)
	if waitErr != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 800 {
			msg = msg[:800]
		}
		return fmt.Errorf("selftest failed: %v: %s", waitErr, msg)
	}
	return nil
}

// killTree kills the launcher's process group and every process carrying the
// run's unique outer UID (closing setsid/double-fork escapes and descendants).
func killTree(pid, uid int) {
	if pid > 0 {
		_ = unix.Kill(-pid, unix.SIGKILL)
		_ = unix.Kill(pid, unix.SIGKILL)
	}
	killUID(uid)
}

func processIsZombie(pid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "State:") {
			return strings.Contains(line, "\tZ")
		}
	}
	return false
}

func countLiveUIDProcesses(uid int) int {
	if uid <= 0 {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if processHasUID(pid, uid) && !processIsZombie(pid) {
			n++
		}
	}
	return n
}

// waitUIDGone kills and waits briefly until no live process has the run UID.
func waitUIDGone(uid int, timeout time.Duration) {
	if uid <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		if countLiveUIDProcesses(uid) == 0 {
			return
		}
		if time.Now().After(deadline) {
			killUID(uid)
			return
		}
		killUID(uid)
		time.Sleep(10 * time.Millisecond)
	}
}
