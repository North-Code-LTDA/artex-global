package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RunnerConfig configures the sandbox sidecar. Defaults are production paths.
type RunnerConfig struct {
	SocketPath   string
	GrantsDir    string
	EgressSocket string
	ArtexAPIURL  string
	WorkRoots    []string
}

// Runner is the isolated command execution service.
type Runner struct {
	cfg      RunnerConfig
	roots    []string
	ipt      *iptablesManager
	ln       net.Listener
	srv      *http.Server
	closeOne sync.Once

	mu       sync.Mutex
	nextUID  int
	usedUIDs map[int]bool
	nextGID  int
	usedGIDs map[int]bool
	taskGIDs map[int64]int
	active   map[string]context.CancelFunc
	wg       sync.WaitGroup
	closed   bool
}

var runIDRe = regexp.MustCompile(`^[a-f0-9]{16,64}$`)

// NewRunner validates paths, installs the iptables isolation chain and
// prepares the broker directories. It fails closed if isolation cannot be set
// up.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		cfg.SocketPath = DefaultSocketPath
	}
	dir := filepath.Dir(cfg.SocketPath)
	if strings.TrimSpace(cfg.GrantsDir) == "" {
		cfg.GrantsDir = filepath.Join(dir, "grants")
	}
	if strings.TrimSpace(cfg.EgressSocket) == "" {
		cfg.EgressSocket = filepath.Join(dir, "egress-proxy.sock")
	}
	if strings.TrimSpace(cfg.ArtexAPIURL) == "" {
		cfg.ArtexAPIURL = DefaultArtexAPIURL
	}
	if len(cfg.WorkRoots) == 0 {
		cfg.WorkRoots = []string{DefaultWorkRootTasks, DefaultWorkRootSess}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.GrantsDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.GrantsDir, 0o700); err != nil {
		return nil, err
	}
	// Grant files are one-shot; anything left in the grants dir at startup is
	// stale (defense in depth even if the server did not clean its side).
	if entries, err := os.ReadDir(cfg.GrantsDir); err == nil {
		for _, e := range entries {
			_ = os.Remove(filepath.Join(cfg.GrantsDir, e.Name()))
		}
	}
	// Remove stale per-run /tmp workspaces and legacy CA files from a prior
	// container lifecycle (GID counters restart at 30000, so residue could be
	// reachable by a future task with the same GID).
	if entries, err := os.ReadDir("/tmp"); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, "artex-run-") || strings.HasPrefix(name, "artex-egress-ca-") {
				_ = os.RemoveAll(filepath.Join("/tmp", name))
			}
		}
	}
	var roots []string
	for _, raw := range cfg.WorkRoots {
		root := filepath.Clean(strings.TrimSpace(raw))
		if root == "" || !filepath.IsAbs(root) {
			return nil, fmt.Errorf("sandbox: work root must be absolute: %q", raw)
		}
		if err := os.MkdirAll(root, 0o755); err != nil {
			return nil, err
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, err
		}
		roots = append(roots, resolved)
	}
	ipt, err := newIPTablesManager()
	if err != nil {
		return nil, err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		ipt.close()
		return nil, fmt.Errorf("sandbox: prctl no_new_privs: %w", err)
	}
	r := &Runner{
		cfg:      cfg,
		roots:    roots,
		ipt:      ipt,
		nextUID:  20000,
		usedUIDs: map[int]bool{},
		nextGID:  30000,
		usedGIDs: map[int]bool{},
		taskGIDs: map[int64]int{},
		active:   map[string]context.CancelFunc{},
	}
	return r, nil
}

// Start binds the 0600 Unix socket and begins serving.
func (r *Runner) Start() error {
	if info, err := os.Lstat(r.cfg.SocketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("sandbox: socket path %s exists and is not a socket", r.cfg.SocketPath)
		}
		_ = os.Remove(r.cfg.SocketPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	ln, err := net.Listen("unix", r.cfg.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(r.cfg.SocketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(r.cfg.SocketPath)
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"service":"artex-sandbox"}`)
	})
	mux.HandleFunc("POST /v1/exec", r.handleExec)
	r.ln = ln
	r.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		if err := r.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("[sandbox] serve: %v", err)
		}
	}()
	return nil
}

// Close stops the sidecar, cancels active runs, kills any remaining sandbox
// UIDs and removes the iptables chain/socket.
func (r *Runner) Close() {
	if r == nil {
		return
	}
	r.closeOne.Do(func() {
		r.mu.Lock()
		r.closed = true
		cancels := make([]context.CancelFunc, 0, len(r.active))
		for _, c := range r.active {
			cancels = append(cancels, c)
		}
		r.mu.Unlock()
		for _, c := range cancels {
			c()
		}
		if r.srv != nil {
			_ = r.srv.Close()
		}
		_ = os.Remove(r.cfg.SocketPath)
		done := make(chan struct{})
		go func() { r.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		r.mu.Lock()
		for uid := range r.usedUIDs {
			killUID(uid)
		}
		r.mu.Unlock()
		if r.ipt != nil {
			r.ipt.close()
		}
	})
}

// Run starts the runner and blocks until ctx is canceled or a signal arrives.
func (r *Runner) Run(ctx context.Context) error {
	if err := r.Start(); err != nil {
		return err
	}
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	r.Close()
	return nil
}

func (r *Runner) handleExec(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	writeErr := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Error: msg})
	}
	req.Body = http.MaxBytesReader(w, req.Body, 8<<20)
	var in ExecRequest
	dec := json.NewDecoder(req.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(http.StatusBadRequest, "invalid exec request")
		return
	}
	if !runIDRe.MatchString(in.RunID) {
		writeErr(http.StatusBadRequest, "invalid run_id")
		return
	}
	if strings.TrimSpace(in.Command) == "" || len(in.Command) > 256*1024 {
		writeErr(http.StatusBadRequest, "invalid command")
		return
	}
	grant, err := r.consumeGrant(in.RunID)
	if err != nil {
		writeErr(http.StatusForbidden, err.Error())
		return
	}
	workDir, err := r.resolveWorkDir(in.WorkingDir)
	if err != nil {
		writeErr(http.StatusForbidden, err.Error())
		return
	}
	uid, gid, err := r.allocRunIDs(grant.TaskID)
	if err != nil {
		writeErr(http.StatusTooManyRequests, err.Error())
		return
	}
	proxyPort, apiPort := 0, 0
	rulesAdded := true // conservative: cleanup will try to delete any partial rules
	uidFinalized := false
	defer func() {
		if uidFinalized {
			return
		}
		killUID(uid)
		if rulesAdded {
			if rerr := r.ipt.removeRun(uid, proxyPort, apiPort); rerr != nil {
				log.Printf("[sandbox] WARN keeping uid=%d reserved after rule cleanup failure: %v", uid, rerr)
				return // never recycle a UID whose iptables rule may still exist
			}
		}
		r.releaseUID(uid)
	}()

	proxyFwd, err := newProxyForwarder(r.cfg.EgressSocket, grant.ProxyToken)
	if err != nil {
		writeErr(http.StatusServiceUnavailable, "sandbox proxy forwarder unavailable")
		return
	}
	defer proxyFwd.Close()
	proxyPort = proxyFwd.Port()

	var apiFwd *toolAPIForwarder
	if strings.TrimSpace(grant.ToolToken) != "" {
		apiFwd, err = newToolAPIForwarder(r.cfg.ArtexAPIURL, grant.ToolToken)
		if err != nil {
			writeErr(http.StatusServiceUnavailable, "sandbox toolchain broker unavailable")
			return
		}
		defer apiFwd.Close()
		apiPort = apiFwd.Port()
	}

	if err := r.ipt.addRun(uid, proxyPort, apiPort); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox isolation setup failed")
		return
	}

	// Per-run private HOME/TMPDIR: root-owned group=taskGID 0770+setgid, so
	// cross-task access is impossible even if the child chmods its files, and
	// same-task runs share the directory through the task GID.
	runTmp := filepath.Join("/tmp", "artex-run-"+in.RunID)
	if err := os.Mkdir(runTmp, 0o770); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox runtime dir setup failed")
		return
	}
	defer os.RemoveAll(runTmp)
	if err := os.Lchown(runTmp, 0, gid); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox runtime dir setup failed")
		return
	}
	if err := os.Chmod(runTmp, os.FileMode(0o770)|os.ModeSetgid|os.ModeSticky); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox runtime dir setup failed")
		return
	}

	caPath := ""
	if strings.TrimSpace(grant.CAPEM) != "" {
		block, _ := pem.Decode([]byte(grant.CAPEM))
		if block == nil || block.Type != "CERTIFICATE" {
			writeErr(http.StatusForbidden, "invalid sandbox CA grant")
			return
		}
		caPath = filepath.Join(runTmp, "ca.pem")
		if err := writeFileExclusive(caPath, []byte(grant.CAPEM), 0o640, 0, gid); err != nil {
			writeErr(http.StatusInternalServerError, "sandbox CA setup failed")
			return
		}
	} else {
		writeErr(http.StatusForbidden, "sandbox proxy CA missing")
		return
	}

	isoRoot, err := r.isolationRoot(workDir)
	if err != nil {
		writeErr(http.StatusForbidden, err.Error())
		return
	}
	if err := prepareWorkDir(isoRoot, gid); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox workdir setup failed")
		return
	}

	// Put the command in a script inside the task/run-protected directory so
	// /proc/<pid>/cmdline never contains command lines/credentials.
	scriptPath := filepath.Join(runTmp, "cmd.sh")
	scriptBody := "umask 0007\n" + in.Command
	// Owner = run UID, group = task GID, mode 0400: only this run can read its
	// command script; same-task concurrent runs get no group/other access.
	if err := writeFileExclusive(scriptPath, []byte(scriptBody), 0o400, uid, gid); err != nil {
		writeErr(http.StatusInternalServerError, "sandbox command setup failed")
		return
	}

	env := buildChildEnv(&grant, in.Env, proxyPort, apiPort, caPath, runTmp)
	timeout := normalizeTimeout(in.TimeoutMS)

	runCtx, cancel := context.WithCancel(req.Context())
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		cancel()
		writeErr(http.StatusServiceUnavailable, "sandbox shutting down")
		return
	}
	r.active[in.RunID] = cancel
	r.wg.Add(1)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.active, in.RunID)
		r.mu.Unlock()
		cancel()
		r.wg.Done()
	}()

	res := runCommand(runCtx, in, workDir, env, uid, gid, timeout, scriptPath)
	res.DurationMS = time.Since(start).Milliseconds()
	killUID(uid)
	if rerr := r.ipt.removeRun(uid, proxyPort, apiPort); rerr != nil {
		log.Printf("[sandbox] WARN keeping uid=%d reserved after rule cleanup failure: %v", uid, rerr)
	} else {
		rulesAdded = false
		r.releaseUID(uid)
	}
	uidFinalized = true

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (r *Runner) consumeGrant(runID string) (Grant, error) {
	path := filepath.Join(r.cfg.GrantsDir, runID+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return Grant{}, fmt.Errorf("sandbox grant missing or already consumed")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(path)
		return Grant{}, fmt.Errorf("sandbox grant has invalid type/permissions")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		_ = os.Remove(path)
		return Grant{}, fmt.Errorf("sandbox grant has invalid owner")
	}
	f, err := os.Open(path)
	if err != nil {
		return Grant{}, fmt.Errorf("sandbox grant unreadable")
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, 64<<10))
	_ = f.Close()
	_ = os.Remove(path)
	if rerr != nil {
		return Grant{}, fmt.Errorf("sandbox grant unreadable")
	}
	var g Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return Grant{}, fmt.Errorf("sandbox grant invalid")
	}
	if g.RunID != runID || g.TaskID <= 0 || strings.TrimSpace(g.ProxyToken) == "" {
		return Grant{}, fmt.Errorf("sandbox grant mismatch")
	}
	now := time.Now().Unix()
	if g.ExpiresAt <= now-2 || g.ExpiresAt > now+int64(maxGrantTTL/time.Second) {
		return Grant{}, fmt.Errorf("sandbox grant expired or invalid")
	}
	return g, nil
}

func (r *Runner) resolveWorkDir(raw string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	if clean == "" || !filepath.IsAbs(clean) {
		return "", fmt.Errorf("sandbox workdir must be absolute")
	}
	lexicalOK := false
	for _, root := range r.roots {
		if strings.HasPrefix(clean, root+string(os.PathSeparator)) {
			lexicalOK = true
			break
		}
	}
	if !lexicalOK {
		return "", fmt.Errorf("sandbox workdir outside allowed roots")
	}
	if err := os.MkdirAll(clean, 0o755); err != nil {
		return "", fmt.Errorf("sandbox workdir unavailable")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("sandbox workdir invalid")
	}
	for _, root := range r.roots {
		if strings.HasPrefix(resolved, root+string(os.PathSeparator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("sandbox workdir escapes allowed roots")
}

func (r *Runner) allocRunIDs(taskID int64) (int, int, error) {
	if taskID <= 0 {
		return 0, 0, fmt.Errorf("sandbox task id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	uid := 0
	for i := 0; i < 30000; i++ {
		cand := r.nextUID
		r.nextUID++
		if r.nextUID > 50000 {
			r.nextUID = 20000
		}
		if r.usedUIDs[cand] {
			continue
		}
		r.usedUIDs[cand] = true
		uid = cand
		break
	}
	if uid == 0 {
		return 0, 0, fmt.Errorf("sandbox uid pool exhausted")
	}
	gid, ok := r.taskGIDs[taskID]
	if !ok {
		for i := 0; i < 20000; i++ {
			cand := r.nextGID
			r.nextGID++
			if r.nextGID > 50000 {
				r.nextGID = 30000
			}
			if r.usedGIDs[cand] {
				continue
			}
			r.usedGIDs[cand] = true
			gid = cand
			break
		}
		if gid == 0 {
			delete(r.usedUIDs, uid)
			return 0, 0, fmt.Errorf("sandbox gid pool exhausted")
		}
		r.taskGIDs[taskID] = gid
	}
	return uid, gid, nil
}

// isolationRoot returns the per-task (tasks/<id>) or per-session
// (sessions/<id>) directory shared by all runs of the same task/conversation
// and isolated from other tasks.
func (r *Runner) isolationRoot(workDir string) (string, error) {
	for _, root := range r.roots {
		if !strings.HasPrefix(workDir, root+string(os.PathSeparator)) {
			continue
		}
		rel := strings.TrimPrefix(workDir, root+string(os.PathSeparator))
		first := strings.Split(rel, string(os.PathSeparator))[0]
		if first == "" || first == "." || first == ".." {
			return "", fmt.Errorf("sandbox workdir missing isolation component")
		}
		iso := filepath.Join(root, first)
		if !strings.HasPrefix(iso, root+string(os.PathSeparator)) {
			return "", fmt.Errorf("sandbox isolation root escapes work root")
		}
		return iso, nil
	}
	return "", fmt.Errorf("sandbox workdir outside allowed roots")
}

func (r *Runner) releaseUID(uid int) {
	r.mu.Lock()
	delete(r.usedUIDs, uid)
	r.mu.Unlock()
}

func writeFileExclusive(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular existing file")
		}
		return fmt.Errorf("template file already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return err
	}
	if err := unix.Fchown(fd, uid, gid); err != nil {
		_ = unix.Close(fd)
		_ = os.Remove(path)
		return err
	}
	if err := unix.Fchmod(fd, uint32(mode.Perm())); err != nil {
		_ = unix.Close(fd)
		_ = os.Remove(path)
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		_ = os.Remove(path)
		return fmt.Errorf("invalid file descriptor")
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return werr
	}
	if cerr != nil {
		_ = os.Remove(path)
		return cerr
	}
	return nil
}

func normalizeTimeout(ms int) time.Duration {
	if ms <= 0 {
		ms = 120000
	}
	d := time.Duration(ms) * time.Millisecond
	if d > maxCommandTimeout {
		d = maxCommandTimeout
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

func buildChildEnv(g *Grant, supplied []string, proxyPort, apiPort int, caPath, runTmp string) []string {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + runTmp,
		"TMPDIR=" + runTmp,
		"TMP=" + runTmp,
		"TEMP=" + runTmp,
		"LANG=C.UTF-8",
		"TERM=dumb",
		"PAGER=cat",
		"GIT_PAGER=cat",
		"SYSTEMD_PAGER=",
		"DEBIAN_FRONTEND=noninteractive",
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"all_proxy=" + proxyURL,
		"NO_PROXY=",
		"no_proxy=",
		"NODE_USE_ENV_PROXY=1",
		"SSL_CERT_FILE=" + caPath,
		"CURL_CA_BUNDLE=" + caPath,
		"REQUESTS_CA_BUNDLE=" + caPath,
		"GIT_SSL_CAINFO=" + caPath,
		"NODE_EXTRA_CA_CERTS=" + caPath,
		fmt.Sprintf("ARTEX_TASK_ID=%d", g.TaskID),
	}
	if g.IntentID > 0 {
		env = append(env, fmt.Sprintf("ARTEX_INTENT_ID=%d", g.IntentID))
	}
	if apiPort > 0 {
		env = append(env, fmt.Sprintf("ARTEX_TOOL_API_URL=http://127.0.0.1:%d", apiPort))
	}
	// Only non-secret, allowlisted values from the caller are accepted. Proxy,
	// CA and token variables are always discarded and rebuilt above.
	allowed := map[string]bool{
		"ARTEX_ENGAGEMENT_MODE": true,
		"ARTEX_TOOL_TIMEOUT":    true,
	}
	seen := map[string]bool{}
	for _, kv := range supplied {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || strings.ContainsAny(k, "\x00\n\r") || strings.ContainsAny(v, "\x00") {
			continue
		}
		up := strings.ToUpper(k)
		if strings.Contains(up, "TOKEN") || strings.Contains(up, "PROXY") || strings.Contains(up, "SECRET") ||
			strings.Contains(up, "PASSWORD") || strings.Contains(up, "API_KEY") || strings.Contains(up, "CA_") ||
			strings.Contains(up, "CERT") {
			continue
		}
		if !allowed[k] && !strings.HasPrefix(k, "TOOL_") {
			continue
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		env = append(env, k+"="+v)
	}
	return env
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.limit - b.buf.Len()
	if remain <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		b.truncated = true
		_, _ = b.buf.Write(p[:remain])
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runCommand(ctx context.Context, req ExecRequest, workDir string, env []string, uid, gid int, timeout time.Duration, scriptPath string) ExecResult {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell, scriptPath)
	cmd.Dir = workDir
	cmd.Env = env
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}},
		Setpgid:    true,
	}
	lb := &limitedBuffer{limit: maxOutputBytes}
	cmd.Stdout = lb
	cmd.Stderr = lb
	if err := cmd.Start(); err != nil {
		log.Printf("[sandbox] start command failed (uid=%d): %v", uid, err)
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
		killProcessGroup(pid)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("process did not exit after kill")
		}
	case <-ctx.Done():
		res.Canceled = true
		killProcessGroup(pid)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("process did not exit after cancel")
		}
	}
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

func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = unix.Kill(-pid, unix.SIGKILL)
	_ = unix.Kill(pid, unix.SIGKILL)
}

// killUID kills every process whose real/effective/saved/fs UID matches uid.
// This closes the setsid/double-fork escape from the process group.
func killUID(uid int) {
	if uid <= 0 {
		return
	}
	for pass := 0; pass < 2; pass++ {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return
		}
		killed := false
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 0 || pid == os.Getpid() {
				continue
			}
			if processHasUID(pid, uid) {
				_ = unix.Kill(pid, unix.SIGKILL)
				killed = true
			}
		}
		if !killed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func processHasUID(pid, uid int) bool {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 4096))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		for _, f := range fields {
			if v, err := strconv.Atoi(f); err == nil && v == uid {
				return true
			}
		}
		return false
	}
	return false
}

// secureWorkEntry opens one workspace entry with O_NOFOLLOW and applies
// ownership/permissions via the already-open descriptor (no symlink following /
// no path-based TOCTOU). Symlinks are skipped entirely.
func secureWorkEntry(path string, gid int) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENXIO) ||
			errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EISDIR) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if err := unix.Fchown(fd, -1, gid); err != nil {
			return err
		}
		return unix.Fchmod(fd, uint32(0o770|unix.S_ISGID))
	case unix.S_IFREG:
		if err := unix.Fchown(fd, -1, gid); err != nil {
			return err
		}
		perm := uint32(0o660)
		if st.Mode&0o100 != 0 {
			perm |= 0o110
		}
		return unix.Fchmod(fd, perm)
	default:
		return nil
	}
}

// prepareWorkDir secures the per-task/session isolation root: group = task GID
// (so same-task runs share it), group rwx + setgid on dirs, group rw on files,
// and no access for other tasks (other bits cleared). It opens entries with
// O_NOFOLLOW and uses fchown/fchmod on descriptors to avoid symlink TOCTOU.
func prepareWorkDir(root string, gid int) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	if err := unix.Fchown(fd, -1, gid); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if err := unix.Fchmod(fd, uint32(0o770|unix.S_ISGID)); err != nil {
		_ = unix.Close(fd)
		return err
	}
	_ = unix.Close(fd)
	return filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if path == root || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if err := secureWorkEntry(path, gid); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		return nil
	})
}
