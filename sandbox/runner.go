package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/vault"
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
	sessions map[string]*session
	wg       sync.WaitGroup
	closed   bool
	// lockedDown is the sticky kill-switch state: set by emergency-stop and
	// cleared only by explicit resume (when the operator disables the switch).
	lockedDown bool
}

var runIDRe = regexp.MustCompile(`^[a-f0-9]{16,64}$`)
var grantSecretKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)

// NewRunner validates paths, installs the iptables isolation chain and
// prepares the broker directories. It fails closed if isolation cannot be set
// up.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("sandbox: rootless isolation requires GOARCH=amd64 (got %s)", runtime.GOARCH)
	}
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
		sessions: map[string]*session{},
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
	if err := r.selfTestRootless(); err != nil {
		return fmt.Errorf("sandbox: rootless self-test failed: %w", err)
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
	mux.HandleFunc("GET /v1/sessions", r.handleSessionList)
	mux.HandleFunc("POST /v1/exec", r.handleExec)
	mux.HandleFunc("POST /v1/session/start", r.handleSessionStart)
	mux.HandleFunc("POST /v1/session/cancel", r.handleSessionCancel)
	mux.HandleFunc("POST /v1/emergency-stop", r.handleEmergencyStop)
	mux.HandleFunc("POST /v1/resume", r.handleResume)
	mux.HandleFunc("GET /v1/session/attach", r.handleSessionAttach)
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
		sessions := make([]*session, 0, len(r.sessions))
		for _, s := range r.sessions {
			sessions = append(sessions, s)
		}
		r.mu.Unlock()
		for _, c := range cancels {
			c()
		}
		for _, s := range sessions {
			s.requestTerminate()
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

// emergencyStop cancels all active exec runs and sessions, kills their process
// trees via cancellation/termination, and enforces the lockdown iptables chain
// (only root RETURN + catch-all reject remain) so raw/proxy allow rules are gone.
func (r *Runner) emergencyStop() error {
	r.mu.Lock()
	r.lockedDown = true
	cancels := make([]context.CancelFunc, 0, len(r.active))
	for _, c := range r.active {
		cancels = append(cancels, c)
	}
	sessions := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	r.mu.Unlock()
	// Lock the iptables manager first so any concurrent addRun fails closed
	// before this flush removes all dynamic rules.
	if r.ipt != nil {
		if err := r.ipt.lockdown(); err != nil {
			for _, c := range cancels {
				c()
			}
			for _, s := range sessions {
				s.requestTerminate()
			}
			return err
		}
	}
	for _, c := range cancels {
		c()
	}
	for _, s := range sessions {
		s.requestTerminate()
	}
	return nil
}

func (r *Runner) resume() error {
	if r.ipt != nil {
		if err := r.ipt.resume(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.lockedDown = false
	r.mu.Unlock()
	return nil
}

func (r *Runner) handleResume(w http.ResponseWriter, _ *http.Request) {
	if err := r.resume(); err != nil {
		log.Printf("[sandbox] resume failed: %v", err)
		writeSandboxError(w, http.StatusInternalServerError, "sandbox resume failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (r *Runner) isLockedDown() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed || r.lockedDown
}

func (r *Runner) handleEmergencyStop(w http.ResponseWriter, _ *http.Request) {
	if err := r.emergencyStop(); err != nil {
		writeSandboxError(w, http.StatusInternalServerError, "emergency stop failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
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
	if _, perr := normalizeLoopbackPorts(in.LoopbackPorts); perr != nil {
		writeErr(http.StatusBadRequest, perr.Error())
		return
	}
	if r.isLockedDown() {
		writeErr(http.StatusServiceUnavailable, "sandbox is locked down (kill switch active)")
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
	pr, err := r.prepareRun(grant, workDir, in.DirectCIDRs, in.LoopbackPorts)
	if err != nil {
		var se *sandboxError
		if errors.As(err, &se) {
			writeErr(se.code, se.msg)
		} else {
			writeErr(http.StatusInternalServerError, "sandbox setup failed")
		}
		return
	}
	defer pr.cleanup()

	// The command script lives 0400 owner=run UID in the private run dir on
	// the host and is copied by the inner helper into the private rootfs tmpfs.
	scriptPath, err := pr.writeScript("umask 0007\n" + in.Command)
	if err != nil {
		writeErr(http.StatusInternalServerError, "sandbox command setup failed")
		return
	}

	env := buildChildEnv(&grant, in.Env, pr.proxyPort, pr.apiPort)
	timeout := normalizeTimeout(in.TimeoutMS)

	runCtx, cancel := context.WithCancel(req.Context())
	r.mu.Lock()
	if r.closed || r.lockedDown {
		r.mu.Unlock()
		cancel()
		writeErr(http.StatusServiceUnavailable, "sandbox is locked down (kill switch active)")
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

	res := runRootlessExec(runCtx, in, pr, timeout, env, scriptPath)
	pr.cleanup()
	if vals := grantSecretValues(&grant); len(vals) > 0 {
		res.Output = vault.Redact(res.Output, vals)
		res.Error = vault.Redact(res.Error, vals)
	}
	res.DurationMS = time.Since(start).Milliseconds()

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
	raw, rerr := io.ReadAll(io.LimitReader(f, 256<<10))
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
	if err := validateGrantSecrets(g.Secrets); err != nil {
		return Grant{}, fmt.Errorf("sandbox grant invalid secrets")
	}
	return g, nil
}

func validateGrantSecrets(secrets map[string]string) error {
	if len(secrets) > 8 {
		return errors.New("too many grant secrets")
	}
	total := 0
	for k, v := range secrets {
		if !grantSecretKeyRe.MatchString(k) || len(v) == 0 || len(v) > 64<<10 || strings.ContainsRune(v, 0) {
			return errors.New("invalid grant secret")
		}
		total += len(v)
	}
	if total > 48<<10 {
		return errors.New("grant secrets too large")
	}
	return nil
}

func grantSecretValues(g *Grant) []string {
	if g == nil || len(g.Secrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(g.Secrets))
	for _, v := range g.Secrets {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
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

func buildChildEnv(g *Grant, supplied []string, proxyPort, apiPort int) []string {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	caPath := DefaultCARuntimePath
	env := []string{
		"PATH=" + childPath,
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
		"HOSTNAME=" + sandboxHostname(g.RunID),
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
	pwPathDefault := false
	if _, err := os.Stat("/ms-playwright"); err == nil {
		env = append(env, "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright")
		pwPathDefault = true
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
		"ARTEX_ENGAGEMENT_MODE":    true,
		"ARTEX_TOOL_TIMEOUT":       true,
		"PLAYWRIGHT_BROWSERS_PATH": true,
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
		if k == "PLAYWRIGHT_BROWSERS_PATH" && pwPathDefault {
			continue
		}
		seen[k] = true
		env = append(env, k+"="+v)
	}
	if len(g.Secrets) > 0 {
		keys := make([]string, 0, len(g.Secrets))
		for k := range g.Secrets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := g.Secrets[k]
			if v == "" || strings.ContainsRune(v, 0) {
				continue
			}
			env = append(env, "ARTEX_SECRET_"+k+"="+v)
		}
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
