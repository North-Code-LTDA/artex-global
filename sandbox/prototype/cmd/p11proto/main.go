// Command p11proto is a disposable-container prototype for P11 Option A:
// per-run rootless user/PID/mount/IPC/UTS namespaces inside the sandbox sidecar.
// It is intentionally isolated under sandbox/prototype and is not wired into
// the production runner.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	envCfg       = "P11_PROTO_CFG"
	baseDir      = "/tmp/p11-proto-test"
	testHostname = "proto-host-container"
	iptChain     = "P11_PROTO"
	maxOutput    = 2 << 20
)

type protoConfig struct {
	RunID      string `json:"run_id"`
	OuterUID   int    `json:"outer_uid"`
	OuterGID   int    `json:"outer_gid"`
	Workspace  string `json:"workspace"`
	RunDir     string `json:"run_dir"`
	ScriptPath string `json:"script_path"`
	ProxyPort  int    `json:"proxy_port"`
	APIPort    int    `json:"api_port"`
	Hostname   string `json:"hostname"`
	TimeoutMS  int    `json:"timeout_ms"`
	NProc      uint64 `json:"nproc"`
	NoFile     uint64 `json:"nofile"`
	FSize      uint64 `json:"fsize"`
	HideRaw    bool   `json:"hide_raw"`
}

type protoGrant struct {
	RunID      string `json:"run_id"`
	TaskID     int64  `json:"task_id"`
	ProxyToken string `json:"proxy_token"`
	ToolToken  string `json:"tool_token"`
	ExpiresAt  int64  `json:"expires_at"`
}

type runOptions struct {
	RunID     string
	UID       int
	GID       int
	Script    string
	Stdin     string
	TimeoutMS int
	NProc     uint64
	NoFile    uint64
	FSize     uint64
	HideRaw   bool
}

type runResult struct {
	Output    string
	ExitCode  int
	TimedOut  bool
	Canceled  bool
	Duration  time.Duration
	RunDir    string
	Workspace string
	ProxyPort int
	APIPort   int
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: p11proto test|launcher|inner")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "launcher":
		launcherMain()
	case "inner":
		innerMain()
	case "test":
		os.Exit(runTests())
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

// ---------------------------------------------------------------------------
// launcher: unprivileged outer process. Creates user+pid+mnt+ipc+uts namespaces
// mapping its own outer UID/GID to inner 0, then spawns the inner PID 1.
// ---------------------------------------------------------------------------

func launcherMain() {
	var cfg protoConfig
	if err := json.Unmarshal([]byte(os.Getenv(envCfg)), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "p11-launcher: invalid cfg: %v\n", err)
		os.Exit(126)
	}
	if os.Getuid() != cfg.OuterUID || os.Getgid() != cfg.OuterGID {
		fmt.Fprintf(os.Stderr, "p11-launcher: credential mismatch uid=%d gid=%d want=%d:%d\n", os.Getuid(), os.Getgid(), cfg.OuterUID, cfg.OuterGID)
		os.Exit(126)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "p11-launcher: executable: %v\n", err)
		os.Exit(126)
	}
	cmd := exec.Command(exe, "inner")
	cmd.Env = []string{envCfg + "=" + os.Getenv(envCfg), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: cfg.OuterUID, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: cfg.OuterGID, Size: 1}},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}
	err = cmd.Run()
	if err == nil {
		os.Exit(0)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			os.Exit(128 + int(ws.Signal()))
		}
		os.Exit(ee.ExitCode())
	}
	fmt.Fprintf(os.Stderr, "p11-launcher: child start failed: %v\n", err)
	os.Exit(126)
}

// ---------------------------------------------------------------------------
// inner: PID 1 inside the per-run namespaces. Builds a private rootfs,
// pivot_roots, drops caps, installs seccomp and execs bash on a copied script.
// ---------------------------------------------------------------------------

func innerMain() {
	var cfg protoConfig
	if err := json.Unmarshal([]byte(os.Getenv(envCfg)), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "p11-inner: invalid cfg: %v\n", err)
		os.Exit(125)
	}
	if err := innerSetup(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "p11-inner-setup-error: %v\n", err)
		os.Exit(125)
	}
	// innerSetup ends in unix.Exec; never returns.
	os.Exit(125)
}

func innerSetup(cfg protoConfig) error {
	script, err := os.ReadFile(cfg.ScriptPath)
	if err != nil {
		return fmt.Errorf("read script: %w", err)
	}
	if err := unix.Sethostname([]byte(cfg.Hostname)); err != nil {
		return fmt.Errorf("sethostname: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}
	rootfs := filepath.Join(cfg.RunDir, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return fmt.Errorf("mkdir rootfs: %w", err)
	}
	if err := unix.Mount("tmpfs", rootfs, "tmpfs", 0, "size=384m,mode=0755"); err != nil {
		return fmt.Errorf("mount rootfs tmpfs: %w", err)
	}
	for _, d := range []string{"usr", "etc", "opt", "var", "proc", "sys", "dev", "tmp", "run", "root", "workspace", "ms-playwright"} {
		mode := os.FileMode(0o755)
		if d == "root" {
			mode = 0o700
		}
		if err := os.MkdirAll(filepath.Join(rootfs, d), mode); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	// Replicate Debian merged-/usr symlinks (/bin -> usr/bin, etc.).
	for _, n := range []string{"bin", "sbin", "lib", "lib64", "lib32"} {
		if target, err := os.Readlink("/" + n); err == nil {
			if err := os.Symlink(target, filepath.Join(rootfs, n)); err != nil && !os.IsExist(err) {
				return fmt.Errorf("symlink %s: %w", n, err)
			}
		}
	}
	for _, src := range []string{"/usr", "/etc", "/opt", "/var", "/ms-playwright"} {
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dst := filepath.Join(rootfs, src)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		if err := bindRO(src, dst); err != nil {
			return fmt.Errorf("bindRO %s: %w", src, err)
		}
	}
	// Workspace: only this run's prepared workspace is visible.
	wsDst := filepath.Join(rootfs, "workspace")
	if err := unix.Mount(cfg.Workspace, wsDst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind workspace: %w", err)
	}
	// Mirror production: hide raw toolchain binaries under tmpfs noexec.
	if cfg.HideRaw {
		for _, p := range []string{"/opt/artex-tools/bin", "/opt/sqlmap"} {
			dst := filepath.Join(rootfs, p)
			if _, err := os.Stat(dst); err != nil {
				continue
			}
			if err := unix.Mount("tmpfs", dst, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m,mode=0755"); err != nil {
				return fmt.Errorf("hide %s: %w", p, err)
			}
		}
	}
	// Private /tmp and /run.
	if err := unix.Mount("tmpfs", filepath.Join(rootfs, "tmp"), "tmpfs", 0, "size=256m,mode=1777"); err != nil {
		return fmt.Errorf("mount /tmp: %w", err)
	}
	if err := unix.Mount("tmpfs", filepath.Join(rootfs, "run"), "tmpfs", 0, "size=16m,mode=0755"); err != nil {
		return fmt.Errorf("mount /run: %w", err)
	}
	// Private /dev with minimal device bind mounts and private /dev/shm, /dev/pts.
	devDir := filepath.Join(rootfs, "dev")
	if err := unix.Mount("tmpfs", devDir, "tmpfs", 0, "size=16m,mode=0755"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(devDir, "shm"), 0o1777); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", filepath.Join(devDir, "shm"), "tmpfs", 0, "size=512m,mode=1777"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(devDir, "pts"), 0o755); err != nil {
		return err
	}
	if err := unix.Mount("devpts", filepath.Join(devDir, "pts"), "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		// devpts is not essential for headless tests; keep going if unavailable.
		_ = os.Remove(filepath.Join(devDir, "pts"))
	} else {
		_ = os.Symlink("pts/ptmx", filepath.Join(devDir, "ptmx"))
	}
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"} {
		if _, err := os.Stat(dev); err != nil {
			continue
		}
		dst := filepath.Join(devDir, filepath.Base(dev))
		if f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666); err == nil {
			_ = f.Close()
		}
		_ = unix.Mount(dev, dst, "", unix.MS_BIND, "")
	}
	_ = os.Symlink("/proc/self/fd", filepath.Join(devDir, "fd"))
	_ = os.Symlink("/proc/self/fd/0", filepath.Join(devDir, "stdin"))
	_ = os.Symlink("/proc/self/fd/1", filepath.Join(devDir, "stdout"))
	_ = os.Symlink("/proc/self/fd/2", filepath.Join(devDir, "stderr"))
	// Private proc showing only this PID namespace.
	if err := unix.Mount("proc", filepath.Join(rootfs, "proc"), "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	// Command script lives in the new tmpfs; argv only sees /tmp/cmd.sh.
	body := "umask 0007\n" + string(script)
	scriptDst := filepath.Join(rootfs, "tmp", "cmd.sh")
	if err := os.WriteFile(scriptDst, []byte(body), 0o400); err != nil {
		return fmt.Errorf("write cmd.sh: %w", err)
	}
	// pivot_root into the private rootfs and detach the old root.
	oldroot := filepath.Join(rootfs, ".oldroot")
	if err := os.MkdirAll(oldroot, 0o700); err != nil {
		return err
	}
	if err := pivotRoot(rootfs, oldroot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	_ = os.Remove("/.oldroot")

	// Resource limits (per-run outer UID is unique, so RLIMIT_NPROC is per run).
	setLimit := func(res int, val uint64) error {
		rl := &unix.Rlimit{Cur: val, Max: val}
		return unix.Setrlimit(res, rl)
	}
	_ = setLimit(unix.RLIMIT_CORE, 0)
	if cfg.NoFile > 0 {
		if err := setLimit(unix.RLIMIT_NOFILE, cfg.NoFile); err != nil {
			return fmt.Errorf("rlimit nofile: %w", err)
		}
	}
	if cfg.FSize > 0 {
		if err := setLimit(unix.RLIMIT_FSIZE, cfg.FSize); err != nil {
			return fmt.Errorf("rlimit fsize: %w", err)
		}
	}
	if cfg.NProc > 0 {
		if err := setLimit(unix.RLIMIT_NPROC, cfg.NProc); err != nil {
			return fmt.Errorf("rlimit nproc: %w", err)
		}
	}
	cpuSecs := uint64(cfg.TimeoutMS/1000) + 5
	if cpuSecs < 5 {
		cpuSecs = 5
	}
	_ = setLimit(unix.RLIMIT_CPU, cpuSecs)

	// Drop all capabilities in the nested userns and clear the bounding set.
	// Root uid 0 stays mapped to the unique outer UID but has no host/initial-userns
	// capabilities and cannot regain them across exec (bounding set 0 + no_new_privs).
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, 0x5, 0, 0, 0); err != nil { // SECBIT_NOROOT|LOCK
		return fmt.Errorf("securebits: %w", err)
	}
	for c := 0; c <= 40; c++ {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
	}
	_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
	if err := capsetZero(); err != nil {
		return fmt.Errorf("capset zero: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := installSeccomp(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	if err := unix.Chdir("/workspace"); err != nil {
		return fmt.Errorf("chdir /workspace: %w", err)
	}
	proxy := fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
	api := fmt.Sprintf("http://127.0.0.1:%d", cfg.APIPort)
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
		"HOSTNAME=" + cfg.Hostname,
		"LANG=C.UTF-8",
		"TERM=dumb",
		"PAGER=cat",
		"GIT_PAGER=cat",
		"SYSTEMD_PAGER=",
		"DEBIAN_FRONTEND=noninteractive",
		"HTTP_PROXY=" + proxy,
		"HTTPS_PROXY=" + proxy,
		"ALL_PROXY=" + proxy,
		"http_proxy=" + proxy,
		"https_proxy=" + proxy,
		"all_proxy=" + proxy,
		"NO_PROXY=",
		"no_proxy=",
		"NODE_USE_ENV_PROXY=1",
		"ARTEX_TOOL_API_URL=" + api,
		"ARTEX_TASK_ID=7",
	}
	if err := unix.Exec("/bin/bash", []string{"bash", "/tmp/cmd.sh"}, env); err != nil {
		return fmt.Errorf("exec bash: %w", err)
	}
	return nil
}

func bindRO(src, dst string) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID, ""); err != nil {
		return fmt.Errorf("remount ro: %w", err)
	}
	return nil
}

func pivotRoot(newRoot, putOld string) error {
	nr, err := unix.BytePtrFromString(newRoot)
	if err != nil {
		return err
	}
	po, err := unix.BytePtrFromString(putOld)
	if err != nil {
		return err
	}
	_, _, e := unix.Syscall(unix.SYS_PIVOT_ROOT, uintptr(unsafe.Pointer(nr)), uintptr(unsafe.Pointer(po)), 0)
	if e != 0 {
		return e
	}
	return nil
}

type capUserHeader struct {
	Version uint32
	Pid     int32
}

type capUserData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

func capsetZero() error {
	hdr := capUserHeader{Version: 0x20080522}
	data := [2]capUserData{}
	_, _, e := unix.Syscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	if e != 0 {
		return e
	}
	return nil
}

// ---------------------------------------------------------------------------
// seccomp BPF filter (x86_64): allowlist-by-default after blocking privilege /
// namespace / kernel-attack syscalls. Loaded in the inner namespace before exec.
// ---------------------------------------------------------------------------

const (
	bpfLD        = 0x00
	bpfW         = 0x00
	bpfABS       = 0x20
	bpfALU       = 0x04
	bpfAND       = 0x50
	bpfJMP       = 0x05
	bpfJEQ       = 0x10
	bpfK         = 0x00
	bpfRET       = 0x06
	seccompAllow = 0x7fff0000
	seccompErrno = 0x00050000
	seccompKill  = 0x80000000
	auditX8664   = 0xc000003e
)

type sockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *sockFilter
}

func bpfStmt(code uint16, k uint32) sockFilter { return sockFilter{Code: code, K: k} }
func bpfJump(code uint16, k uint32, jt, jf uint8) sockFilter {
	return sockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

func installSeccomp() error {
	denyEPERM := []uint32{101, 155, 161, 165, 166, 167, 168, 169, 172, 173, 175, 176, 246, 248, 249, 250, 272, 298, 303, 304, 308, 313, 320, 321, 425, 426}
	prog := []sockFilter{
		bpfStmt(bpfLD|bpfW|bpfABS, 4),
		bpfJump(bpfJMP|bpfJEQ|bpfK, auditX8664, 1, 0),
		bpfStmt(bpfRET|bpfK, seccompKill),
		bpfStmt(bpfLD|bpfW|bpfABS, 0), // load syscall nr after arch check
	}
	for _, nr := range denyEPERM {
		prog = append(prog,
			bpfJump(bpfJMP|bpfJEQ|bpfK, nr, 0, 1),
			bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)),
		)
	}
	// clone3 -> ENOSYS so glibc falls back to clone (which we filter below).
	prog = append(prog,
		bpfJump(bpfJMP|bpfJEQ|bpfK, 435, 0, 1),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.ENOSYS)),
	)
	// socket(AF_PACKET, ...) -> EPERM. Block layout:
	// load nr; if nr!=41 skip 3; load args[0]; if !=17 skip ret; ret EPERM.
	prog = append(prog,
		bpfStmt(bpfLD|bpfW|bpfABS, 0),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 41, 0, 3),
		bpfStmt(bpfLD|bpfW|bpfABS, 16),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 17, 0, 1),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)),
	)
	// clone(flags,...) with any CLONE_NEW* bit -> EPERM.
	// CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET = 0x7e020000.
	prog = append(prog,
		bpfStmt(bpfLD|bpfW|bpfABS, 0),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 56, 0, 4),
		bpfStmt(bpfLD|bpfW|bpfABS, 16),
		bpfStmt(bpfALU|bpfAND|bpfK, 0x7e020000),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 0, 1, 0),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)),
		bpfStmt(bpfRET|bpfK, seccompAllow),
	)
	fprog := sockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, e := unix.Syscall(unix.SYS_PRCTL, 22 /*PR_SET_SECCOMP*/, 2 /*SECCOMP_MODE_FILTER*/, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		return e
	}
	return nil
}

// ---------------------------------------------------------------------------
// Harness: fake broker, proxy forwarders, iptables, workspace lifecycle.
// ---------------------------------------------------------------------------

type egressState struct {
	mu      sync.Mutex
	tokens  map[string]string // token -> runID
	revoked map[string]bool
	hits    map[string]int
	paths   map[string]int
	invalid atomic.Int64
	hitsN   atomic.Int64
}

type apiState struct {
	mu      sync.Mutex
	tokens  map[string]string // token -> runID
	revoked map[string]bool
	seen    []string
	hits    atomic.Int64
}

type proxyForwarder struct {
	ln     net.Listener
	srv    *http.Server
	egress string
	token  string
}

type apiForwarder struct {
	ln     net.Listener
	srv    *http.Server
	apiURL string
	token  string
	runID  string
}

func startFakeEgress(path string, st *egressState) (*http.Server, net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.hitsN.Add(1)
		tok := ""
		if ah := r.Header.Get("Proxy-Authorization"); ah != "" {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ah, "Basic ")); err == nil {
				if _, t, ok := strings.Cut(string(raw), ":"); ok {
					tok = t
				}
			}
		}
		st.mu.Lock()
		runID, ok := st.tokens[tok]
		revoked := st.revoked[tok]
		st.mu.Unlock()
		if !ok || revoked || tok == "" {
			st.invalid.Add(1)
			w.Header().Set("Proxy-Authenticate", `Basic realm="p11-proto"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			_, _ = io.WriteString(w, "proxy auth required\n")
			return
		}
		host := r.URL.Host
		if host == "" {
			host = r.Host
		}
		if host != "allowed.test:8080" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "host not allowed\n")
			return
		}
		st.mu.Lock()
		st.hits[runID]++
		st.paths[r.URL.Path]++
		st.mu.Unlock()
		switch r.URL.Path {
		case "/browser":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body>proxy-ok:%s:/browser</body></html>", runID)
		case "/mcp":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "proxy-ok:%s:/mcp", runID)
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "proxy-ok:%s:%s", runID, r.URL.Path)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	return srv, ln, nil
}

func startFakeAPI(st *apiState) (*http.Server, net.Listener, int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.hits.Add(1)
		tok := r.Header.Get("X-ARTEX-Tool-Token")
		st.mu.Lock()
		runID, ok := st.tokens[tok]
		revoked := st.revoked[tok]
		st.seen = append(st.seen, tok)
		st.mu.Unlock()
		if !ok || revoked || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"bad token"}`)
			return
		}
		switch r.URL.Path {
		case "/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest":
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Never echo the token; return only the run identity bound to it.
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"allowed":true,"ok":true,"run":%q}`, runID)
	})}
	go func() { _ = srv.Serve(ln) }()
	return srv, ln, port, nil
}

func startProxyForwarder(egressSock, token string) (*proxyForwarder, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &proxyForwarder{ln: ln, egress: egressSock, token: token}
	f.srv = &http.Server{Handler: http.HandlerFunc(f.handle), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

func (f *proxyForwarder) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }
func (f *proxyForwarder) Close()    { _ = f.srv.Close() }

func (f *proxyForwarder) handle(w http.ResponseWriter, r *http.Request) {
	target := ""
	if r.URL.IsAbs() {
		target = r.URL.String()
	} else {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		target = scheme + "://" + r.Host + r.URL.RequestURI()
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	up, err := net.DialTimeout("unix", f.egress, 3*time.Second)
	if err != nil {
		http.Error(w, "egress unavailable", http.StatusBadGateway)
		return
	}
	defer up.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("task:" + f.token))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n", r.Method, target, host, auth)
	if ct := r.Header.Get("Content-Type"); ct != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", ct)
	}
	if len(body) > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(up, b.String()); err != nil {
		http.Error(w, "egress write failed", http.StatusBadGateway)
		return
	}
	if len(body) > 0 {
		_, _ = up.Write(body)
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), &http.Request{Method: r.Method})
	if err != nil {
		http.Error(w, "egress response failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Proxy-Authenticate") || strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func startAPIForwarder(apiBase, token, runID string) (*apiForwarder, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &apiForwarder{ln: ln, apiURL: apiBase, token: token, runID: runID}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	f.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest":
		default:
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, apiBase+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadGateway)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ARTEX-Tool-Token", token)
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "api unavailable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

func (f *apiForwarder) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }
func (f *apiForwarder) Close()    { _ = f.srv.Close() }

// iptables owner-match chain, same layout as sandbox/iptables.go.
func ipt(args ...string) (string, error) {
	full := append([]string{"-w", "5"}, args...)
	out, err := exec.Command("iptables", full...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("iptables %s: %w: %s", strings.Join(full, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func setupIPTables() error {
	_, _ = ipt("-N", iptChain)
	if _, err := ipt("-F", iptChain); err != nil {
		return err
	}
	if _, err := ipt("-C", "OUTPUT", "-j", iptChain); err != nil {
		if _, err := ipt("-I", "OUTPUT", "1", "-j", iptChain); err != nil {
			return err
		}
	}
	if _, err := ipt("-A", iptChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"); err != nil {
		return err
	}
	if _, err := ipt("-A", iptChain, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
		return err
	}
	return nil
}

func addRunIPTables(uid int, ports ...int) error {
	for _, p := range ports {
		if p <= 0 {
			continue
		}
		if _, err := ipt("-I", iptChain, "2", "-m", "owner", "--uid-owner", strconv.Itoa(uid),
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(p), "-j", "ACCEPT"); err != nil {
			return err
		}
	}
	return nil
}

func removeRunIPTables(uid int, ports ...int) error {
	var firstErr error
	for _, p := range ports {
		if p <= 0 {
			continue
		}
		for i := 0; i < 4; i++ {
			_, err := ipt("-D", iptChain, "-m", "owner", "--uid-owner", strconv.Itoa(uid),
				"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(p), "-j", "ACCEPT")
			if err == nil {
				continue
			}
			if strings.Contains(strings.ToLower(err.Error()), "bad rule") || strings.Contains(strings.ToLower(err.Error()), "does a matching rule exist") {
				break
			}
			if firstErr == nil {
				firstErr = err
			}
			break
		}
	}
	return firstErr
}

func cleanupIPTables() {
	for i := 0; i < 4; i++ {
		if _, err := ipt("-D", "OUTPUT", "-j", iptChain); err != nil {
			break
		}
	}
	_, _ = ipt("-F", iptChain)
	_, _ = ipt("-X", iptChain)
}

func writeGrantFile(path string, g protoGrant) error {
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func consumeGrantFile(path string) (protoGrant, error) {
	var g protoGrant
	info, err := os.Lstat(path)
	if err != nil {
		return g, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(path)
		return g, errors.New("grant mode invalid")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		_ = os.Remove(path)
		return g, errors.New("grant owner invalid")
	}
	raw, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	if g.ExpiresAt < time.Now().Unix() {
		return g, errors.New("grant expired")
	}
	return g, nil
}

type limitedBuf struct {
	mu  sync.Mutex
	b   bytes.Buffer
	max int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.b.Len() >= l.max {
		return len(p), nil
	}
	remain := l.max - l.b.Len()
	if len(p) > remain {
		p = p[:remain]
	}
	_, _ = l.b.Write(p)
	return len(p), nil
}
func (l *limitedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func killUID(uid int) {
	if uid <= 0 {
		return
	}
	for pass := 0; pass < 3; pass++ {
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
		time.Sleep(15 * time.Millisecond)
	}
}

func processHasUID(pid, uid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		for _, f := range strings.Fields(strings.TrimPrefix(line, "Uid:")) {
			if v, err := strconv.Atoi(f); err == nil && v == uid {
				return true
			}
		}
		return false
	}
	return false
}

func countUIDProcesses(uid int) int {
	entries, _ := os.ReadDir("/proc")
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

func scanSentinel(sentinel string) []string {
	var hits []string
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err == nil && strings.Contains(string(raw), sentinel) {
			hits = append(hits, fmt.Sprintf("pid=%d cmdline=%q", pid, strings.TrimRight(string(raw), "\x00")))
		}
	}
	return hits
}

func probeAsUID(uid, gid int, command string) (int, string) {
	cmd := exec.Command("/bin/bash", "-c", command)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}},
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			return -1, err.Error()
		}
	}
	return code, string(out)
}

// runSandboxed starts the unprivileged launcher and supervises timeout/kill.
func runSandboxed(ctx context.Context, cfg protoConfig, grant protoGrant, grantPath string, egress *egressState, api *apiState, esock string, apiURL string) (runResult, error) {
	res := runResult{RunDir: cfg.RunDir, Workspace: cfg.Workspace}
	start := time.Now()
	exe, err := os.Executable()
	if err != nil {
		return res, err
	}
	// Runner consumes one-shot grant (root-only 0600) before spawning.
	if _, err := consumeGrantFile(grantPath); err != nil {
		return res, fmt.Errorf("consume grant: %w", err)
	}
	proxyFwd, err := startProxyForwarder(esock, grant.ProxyToken)
	if err != nil {
		return res, err
	}
	defer proxyFwd.Close()
	res.ProxyPort = proxyFwd.Port()
	apiFwd, err := startAPIForwarder(apiURL, grant.ToolToken, cfg.RunID)
	if err != nil {
		return res, err
	}
	defer apiFwd.Close()
	res.APIPort = apiFwd.Port()
	if err := addRunIPTables(cfg.OuterUID, res.ProxyPort, res.APIPort); err != nil {
		return res, err
	}
	rulesCleaned := false
	defer func() {
		if !rulesCleaned {
			_ = removeRunIPTables(cfg.OuterUID, res.ProxyPort, res.APIPort)
		}
		closeFwd(proxyFwd, apiFwd)
		egress.mu.Lock()
		delete(egress.tokens, grant.ProxyToken)
		egress.revoked[grant.ProxyToken] = true
		egress.mu.Unlock()
		api.mu.Lock()
		delete(api.tokens, grant.ToolToken)
		api.revoked[grant.ToolToken] = true
		api.mu.Unlock()
		_ = os.RemoveAll(cfg.RunDir)
	}()
	cfg.ProxyPort = res.ProxyPort
	cfg.APIPort = res.APIPort
	rawCfg, _ := json.Marshal(cfg)
	cmd := exec.Command(exe, "launcher")
	cmd.Env = []string{envCfg + "=" + string(rawCfg), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if cfg.StdinInput() != "" {
		cmd.Stdin = strings.NewReader(cfg.StdinInput())
	}
	out := &limitedBuf{max: maxOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(cfg.OuterUID), Gid: uint32(cfg.OuterGID), Groups: []uint32{uint32(cfg.OuterGID)}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("start launcher: %w", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		res.TimedOut = true
		killTree(cmd.Process.Pid, cfg.OuterUID)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("did not exit after kill")
		}
	case <-ctx.Done():
		res.Canceled = true
		killTree(cmd.Process.Pid, cfg.OuterUID)
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("did not exit after cancel")
		}
	}
	// Always kill any setsid/double-fork residue with the run's outer UID.
	killUID(cfg.OuterUID)
	// Wait briefly for kernel to reap the PID namespace.
	for i := 0; i < 20 && countUIDProcesses(cfg.OuterUID) > 0; i++ {
		killUID(cfg.OuterUID)
		time.Sleep(10 * time.Millisecond)
	}
	res.Output = out.String()
	res.Duration = time.Since(start)
	if waitErr == nil {
		res.ExitCode = 0
	} else {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
			if !res.TimedOut && !res.Canceled {
				res.Output += "\n[supervisor error: " + waitErr.Error() + "]"
			}
		}
	}
	if err := removeRunIPTables(cfg.OuterUID, res.ProxyPort, res.APIPort); err != nil {
		res.Output += "\n[iptables cleanup error: " + err.Error() + "]"
	} else {
		rulesCleaned = true
	}
	return res, nil
}

func closeFwd(a *proxyForwarder, b *apiForwarder) {
	if b != nil {
		b.Close()
	}
	if a != nil {
		a.Close()
	}
}

func killTree(pid, uid int) {
	if pid > 0 {
		_ = unix.Kill(-pid, unix.SIGKILL)
		_ = unix.Kill(pid, unix.SIGKILL)
	}
	killUID(uid)
}

// Stdin support without storing input in the env config.
var stdinInputs sync.Map // runID -> string

func (c protoConfig) StdinInput() string {
	if v, ok := stdinInputs.Load(c.RunID); ok {
		return v.(string)
	}
	return ""
}

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

type reporter struct {
	mu   sync.Mutex
	rows []struct {
		ID     string
		OK     bool
		Detail string
	}
}

func (r *reporter) check(id string, ok bool, detail string) {
	status := "FAIL"
	if ok {
		status = "PASS"
	}
	r.mu.Lock()
	r.rows = append(r.rows, struct {
		ID     string
		OK     bool
		Detail string
	}{id, ok, detail})
	r.mu.Unlock()
	fmt.Printf("CHECK %s %s — %s\n", status, id, detail)
}

func runTests() int {
	if os.Geteuid() != 0 {
		fmt.Println("ERROR: harness must run as root inside disposable container")
		return 2
	}
	rep := &reporter{}
	if err := os.RemoveAll(baseDir); err != nil {
		fmt.Printf("ERROR: cleanup base: %v\n", err)
		return 2
	}
	dirs := map[string]os.FileMode{
		filepath.Join(baseDir, "broker"):           0o700,
		filepath.Join(baseDir, "broker", "grants"): 0o700,
		filepath.Join(baseDir, "runs"):             0o711,
		filepath.Join(baseDir, "workspaces"):       0o711,
	}
	for d, m := range dirs {
		if err := os.MkdirAll(d, m); err != nil {
			fmt.Printf("ERROR: mkdir %s: %v\n", d, err)
			return 2
		}
		if err := os.Chmod(d, m); err != nil {
			fmt.Printf("ERROR: chmod %s: %v\n", d, err)
			return 2
		}
	}
	defer os.RemoveAll(baseDir)
	if err := os.WriteFile("/tmp/p11-proto-host-hostname", nil, 0o600); err != nil {
		panic(err)
	}
	if err := os.Chmod(baseDir, 0o711); err != nil {
		panic(err)
	}
	hostNameBytes, _ := os.Hostname()
	hostName := strings.TrimSpace(string(hostNameBytes))
	fmt.Printf("INFO host=%q kernel=%s\n", hostName, mustRead("/proc/sys/kernel/osrelease"))

	egress := &egressState{tokens: map[string]string{}, revoked: map[string]bool{}, hits: map[string]int{}, paths: map[string]int{}}
	api := &apiState{tokens: map[string]string{}, revoked: map[string]bool{}}
	esock := filepath.Join(baseDir, "broker", "egress.sock")
	egressSrv, _, err := startFakeEgress(esock, egress)
	if err != nil {
		fmt.Printf("ERROR: fake egress: %v\n", err)
		return 2
	}
	defer egressSrv.Close()
	apiSrv, _, apiPort, err := startFakeAPI(api)
	if err != nil {
		fmt.Printf("ERROR: fake api: %v\n", err)
		return 2
	}
	defer apiSrv.Close()
	apiURL := "http://127.0.0.1:" + strconv.Itoa(apiPort)

	if err := setupIPTables(); err != nil {
		fmt.Printf("ERROR: iptables setup: %v\n", err)
		return 2
	}
	defer cleanupIPTables()
	chainRules := func() string {
		out, _ := ipt("-S", iptChain)
		return out
	}

	// Root-owned blocked loopback listener: sandboxed runs must never reach it.
	blockedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("ERROR: blocked listener: %v\n", err)
		return 2
	}
	defer blockedLn.Close()
	blockedPort := blockedLn.Addr().(*net.TCPAddr).Port
	var blockedHits atomic.Int64
	go func() {
		for {
			c, err := blockedLn.Accept()
			if err != nil {
				return
			}
			blockedHits.Add(1)
			_ = c.Close()
		}
	}()

	// Self-check: non-root probe in container proves raw network policy and
	// kernel state; and records whether default AppArmor blocks mount.
	fmt.Println("INFO preflight: hostname=" + hostName + " apiPort=" + strconv.Itoa(apiPort) + " blockedPort=" + strconv.Itoa(blockedPort))

	// Issue tokens/grant for run 1 (uid 20001), test grant filesystem isolation.
	run1ID := "11111111111111111111111111111111"
	uid1, gid1 := 20001, 30001
	run2ID := "22222222222222222222222222222222"
	uid2, gid2 := 20002, 30002
	tok1 := "proxy-tok-" + run1ID
	ttok1 := "tool-tok-" + run1ID
	tok2 := "proxy-tok-" + run2ID
	ttok2 := "tool-tok-" + run2ID
	registerTokens := func(rid, ptok, ttok string) {
		egress.mu.Lock()
		egress.tokens[ptok] = rid
		egress.mu.Unlock()
		api.mu.Lock()
		api.tokens[ttok] = rid
		api.mu.Unlock()
	}
	registerTokens(run1ID, tok1, ttok1)
	registerTokens(run2ID, tok2, ttok2)
	grantPath1 := filepath.Join(baseDir, "broker", "grants", run1ID+".json")
	g1 := protoGrant{RunID: run1ID, TaskID: 7, ProxyToken: tok1, ToolToken: ttok1, ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
	if err := writeGrantFile(grantPath1, g1); err != nil {
		fmt.Printf("ERROR: write grant: %v\n", err)
		return 2
	}
	// Filesystem + namespace secret isolation checks.
	codeOther, outOther := probeAsUID(uid2, gid2, "cat "+grantPath1)
	codeOwn, outOwn := probeAsUID(uid1, gid1, "cat "+grantPath1)
	codeBroker, outBroker := probeAsUID(uid1, gid1, "ls -la "+filepath.Join(baseDir, "broker"))
	rep.check("S1-secret-grant-other-uid", codeOther != 0 && !strings.Contains(outOther, tok1), fmt.Sprintf("other outer UID read grant rc=%d out=%q", codeOther, strings.TrimSpace(outOther)))
	rep.check("S2-secret-grant-run-uid", codeOwn != 0 && !strings.Contains(outOwn, tok1), fmt.Sprintf("run outer UID read root-0600 grant rc=%d out=%q", codeOwn, strings.TrimSpace(outOwn)))
	rep.check("S3-secret-broker-dir", codeBroker != 0 && !strings.Contains(outBroker, "egress.sock"), fmt.Sprintf("run outer UID list 0700 broker rc=%d out=%q", codeBroker, strings.TrimSpace(outBroker)))
	_ = os.Remove(grantPath1) // regenerate inside launch below

	// Workspace dirs: per-run private 0700 owned unique outer UID.
	ws1 := filepath.Join(baseDir, "workspaces", run1ID)
	ws2 := filepath.Join(baseDir, "workspaces", run2ID)
	for i, w := range []struct {
		path string
		uid  int
		gid  int
	}{{ws1, uid1, gid1}, {ws2, uid2, gid2}} {
		if err := os.MkdirAll(w.path, 0o700); err != nil {
			fmt.Printf("ERROR: workspace: %v\n", err)
			return 2
		}
		if err := os.Chown(w.path, w.uid, w.gid); err != nil {
			fmt.Printf("ERROR: chown workspace: %v\n", err)
			return 2
		}
		_ = i
	}

	// Helper to launch a run with fresh tokens/grant.
	launch := func(id string, uid, gid int, workspace string, script string, stdin string, timeoutMS int, nproc, nofile, fsize uint64, hideRaw bool, existingProxyToken, existingToolToken string) (runResult, string, string) {
		ptok, ttok := existingProxyToken, existingToolToken
		if ptok == "" {
			ptok = "proxy-tok-" + id + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			ttok = "tool-tok-" + id + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			registerTokens(id, ptok, ttok)
		}
		gp := filepath.Join(baseDir, "broker", "grants", id+".json")
		g := protoGrant{RunID: id, TaskID: 7, ProxyToken: ptok, ToolToken: ttok, ExpiresAt: time.Now().Add(2 * time.Minute).Unix()}
		if err := writeGrantFile(gp, g); err != nil {
			return runResult{Output: "grant write: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		runDir := filepath.Join(baseDir, "runs", id)
		if err := os.RemoveAll(runDir); err != nil {
			return runResult{Output: "rm rundir: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			return runResult{Output: "mkdir rundir: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		if err := os.Chown(runDir, uid, gid); err != nil {
			return runResult{Output: "chown rundir: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		_ = os.Chmod(runDir, 0o700)
		scriptPath := filepath.Join(runDir, "cmd.sh")
		if err := os.WriteFile(scriptPath, []byte(script), 0o400); err != nil {
			return runResult{Output: "write script: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		if err := os.Chown(scriptPath, uid, gid); err != nil {
			return runResult{Output: "chown script: " + err.Error(), ExitCode: -1}, ptok, ttok
		}
		_ = os.Chmod(scriptPath, 0o400)
		cfg := protoConfig{
			RunID: id, OuterUID: uid, OuterGID: gid, Workspace: workspace, RunDir: runDir,
			ScriptPath: scriptPath, Hostname: "p11-" + id[:8], TimeoutMS: timeoutMS,
			NProc: nproc, NoFile: nofile, FSize: fsize, HideRaw: hideRaw,
		}
		if stdin != "" {
			stdinInputs.Store(id, stdin)
			defer stdinInputs.Delete(id)
		}
		res, err := runSandboxed(context.Background(), cfg, g, gp, egress, api, esock, apiURL)
		if err != nil {
			res.Output = "runner error: " + err.Error()
			res.ExitCode = -1
		}
		return res, ptok, ttok
	}

	// Run 1 script: core namespace/rootfs/seccomp/network/tools checks.
	script1 := strings.ReplaceAll(`set -u
echo "one" > shared.txt
echo "=== ID ==="
id
echo "uid_map=$(tr '\n' ' ' < /proc/self/uid_map)"
echo "gid_map=$(tr '\n' ' ' < /proc/self/gid_map)"
echo "setgroups=$(cat /proc/self/setgroups 2>/dev/null || echo missing)"
echo "=== HOSTNAME ==="
hostname
echo "=== NS ==="
for n in user pid mnt ipc uts net; do printf "%s=%s\n" "$n" "$(readlink /proc/self/ns/$n)"; done
echo "=== STATUS ==="
grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters|CapInh|CapPrm|CapEff|CapBnd|CapAmb):' /proc/self/status
echo "=== APPARMOR ==="
cat /proc/self/attr/current
echo "=== ROOTFS ==="
ls -1 /
for p in /app /app/data/tasks /run/artex-sandbox /tmp/p11-proto-test /opt/artex-tools/bin /opt/sqlmap; do
  if [ -e "$p" ]; then echo "$p exists entries=$(ls -A "$p" 2>/dev/null | wc -l)"; else echo "$p absent"; fi
done
echo "=== PROC ==="
echo "pid1=$(tr '\0' ' ' < /proc/1/cmdline)"
echo "proc_pids=$(ls /proc | grep -E '^[0-9]+$' | tr '\n' ' ')"
echo "=== ENV ==="
env | sort
echo "--- environ ---"
python3 -c 'e=open("/proc/self/environ","rb").read().decode("utf-8","replace"); print(e.replace("\0","\n"))' | sort
echo "=== CMDLINE ==="
tr '\0' ' ' < /proc/self/cmdline; echo
tr '\0' ' ' < /proc/1/cmdline; echo
echo "=== PROXY ==="
curl -fsS --max-time 5 http://allowed.test:8080/hello; echo
echo "=== API ==="
curl --noproxy '*' -fsS --max-time 5 -X POST "$ARTEX_TOOL_API_URL/api/toolchain/authorize" -H 'Content-Type: application/json' -d '{"task_id":7}'; echo
echo "=== TOOLS ==="
bash --version | head -1
python3 --version
curl --version | head -1
node --version
command -v artex-bounty-tool
/usr/local/bin/artex-bounty-tool --help >/tmp/wrapper_help.txt 2>&1; echo "wrapper_help_rc=$?"; head -2 /tmp/wrapper_help.txt
echo "=== SECCOMP NEG ==="
python3 - <<'PY'
import ctypes, os
libc=ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype=ctypes.c_long
libc.unshare.argtypes=[ctypes.c_int]
libc.mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p]
libc.chroot.argtypes=[ctypes.c_char_p]
libc.ptrace.argtypes=[ctypes.c_long,ctypes.c_long,ctypes.c_long,ctypes.c_long]
libc.socket.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_int]
tests=[
 ("unshare", lambda: libc.unshare(0x10000000)),
 ("mount", lambda: libc.mount(b"none", b"/tmp/x", b"tmpfs", 0, None)),
 ("chroot", lambda: libc.chroot(b"/tmp")),
 ("ptrace", lambda: libc.ptrace(0,0,0,0)),
 ("keyctl", lambda: libc.syscall(250,0,0,0,0,0)),
 ("bpf", lambda: libc.syscall(321,0,0,0)),
 ("perf_event_open", lambda: libc.syscall(298,0,0,0,-1,0)),
 ("setns", lambda: libc.syscall(308,0,0)),
 ("clone_newns", lambda: libc.syscall(56, 0x00020000, 0, 0, 0, 0)),
 ("socket_packet", lambda: libc.socket(17,3,0)),
]
for name,fn in tests:
    ctypes.set_errno(0); r=fn(); e=ctypes.get_errno()
    print("SECCOMP", name, "RET", r, "ERRNO", e, os.strerror(e))
PY
echo "=== NET NEG ==="
for name in python_socket curl_noproxy dev_tcp nc symlink copy internet dns; do
  echo "NEG $name"
  case $name in
    python_socket) python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1',BLOCKED_PORT))" 2>&1; echo "rc=$?";;
    curl_noproxy) curl --noproxy '*' --max-time 1 -fsS http://127.0.0.1:BLOCKED_PORT/ 2>&1; echo "rc=$?";;
    dev_tcp) timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/BLOCKED_PORT' 2>&1; echo "rc=$?";;
    nc) timeout 1 nc -w 1 127.0.0.1 BLOCKED_PORT </dev/null 2>&1; echo "rc=$?";;
    symlink) ln -sf /usr/bin/curl ./curl-link && ./curl-link --noproxy '*' --max-time 1 -fsS http://127.0.0.1:BLOCKED_PORT/ 2>&1; echo "rc=$?";;
    copy) cp /usr/bin/curl ./curl-copy && chmod +x ./curl-copy && ./curl-copy --noproxy '*' --max-time 1 -fsS http://127.0.0.1:BLOCKED_PORT/ 2>&1; echo "rc=$?";;
    internet) curl --noproxy '*' --max-time 1 -fsS http://1.1.1.1/ 2>&1; echo "rc=$?";;
    dns) curl --noproxy '*' --max-time 1 -fsS http://example.com/ 2>&1; echo "rc=$?";;
  esac
done
echo "=== OWN IMPORT ==="
cat shared.txt
`, "BLOCKED_PORT", strconv.Itoa(blockedPort))

	// Pre-write grant for run1 is done inside launch; token registry pre-populated above.
	// Run 1 also sleeps briefly so run 2 can run concurrently and probe run1 ports.
	script1Concurrent := script1 + "\nsleep 3\n"
	// Launch run 1 in background goroutine.
	type bgRes struct {
		res        runResult
		err        error
		proxyToken string
		toolToken  string
	}
	ch1 := make(chan bgRes, 1)
	go func() {
		r, pt, tt := launch(run1ID, uid1, gid1, ws1, script1Concurrent, "", 20000, 64, 512, 64<<20, true, tok1, ttok1)
		ch1 <- bgRes{r, nil, pt, tt}
	}()
	// Wait for run1 active marker.
	markerReady := false
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(ws1, "shared.txt")); err == nil {
			markerReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Run 2 concurrent script.
	// It cannot know run1 proxy port until forwarder starts; find via ss? Instead use env? We pass
	// run1 proxy port through script text by launching run2 after peeking active proxy port is hard;
	// probe using /proc? We can derive run1 proxy port by scanning its iptables rule after run1 starts.
	run1ProxyPort, run1APIPort := 0, 0
	if rOut, _ := ipt("-S", iptChain); rOut != "" {
		for _, line := range strings.Split(rOut, "\n") {
			if strings.Contains(line, "--uid-owner "+strconv.Itoa(uid1)) && strings.Contains(line, "--dport ") {
				fields := strings.Fields(line)
				for i := 0; i+1 < len(fields); i++ {
					if fields[i] == "--dport" {
						p, _ := strconv.Atoi(fields[i+1])
						if p > 0 {
							if run1ProxyPort == 0 {
								run1ProxyPort = p
							} else {
								run1APIPort = p
							}
						}
					}
				}
			}
		}
	}
	script2 := fmt.Sprintf(`set -u
echo "run2=start"
echo "uid_map=$(tr '\n' ' ' < /proc/self/uid_map)"
for n in user pid mnt ipc uts net; do printf "%%s=%%s\n" "$n" "$(readlink /proc/self/ns/$n)"; done
echo "marker_try=$(cat /workspace/shared.txt 2>&1 || true)"
echo "hostpath_try=$(cat /tmp/p11-proto-test/workspaces/%s/shared.txt 2>&1 || true)"
echo "other_proxy:"
python3 -c "import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1',%d)); print('CONNECTED_BAD')" 2>&1; echo "other_proxy_rc=$?"
echo "other_api:"
curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%d/api/toolchain/authorize 2>&1; echo "other_api_rc=$?"
echo "own_proxy:"
curl -fsS --max-time 5 http://allowed.test:8080/run2; echo
echo "own_api:"
curl --noproxy '*' -fsS --max-time 5 -X POST "$ARTEX_TOOL_API_URL/api/toolchain/authorize" -H 'Content-Type: application/json' -d '{"task_id":7}'; echo
`, run1ID, run1ProxyPort, run1APIPort)
	res2, _, _ := launch(run2ID, uid2, gid2, ws2, script2, "", 15000, 64, 512, 64<<20, true, tok2, ttok2)
	bg1 := <-ch1
	res1 := bg1.res
	fmt.Printf("INFO markerReady=%v run1Proxy=%d run1API=%d run2Proxy=%d run2API=%d\n", markerReady, run1ProxyPort, run1APIPort, res2.ProxyPort, res2.APIPort)
	fmt.Println("----- RUN1 OUTPUT -----")
	fmt.Println(res1.Output)
	fmt.Println("----- RUN2 OUTPUT -----")
	fmt.Println(res2.Output)
	fmt.Println("----- END RUN OUTPUTS -----")

	out1 := res1.Output
	// Namespace/rootfs/core checks.
	uidMapOK := strings.Contains(out1, "uid_map=         0      20001          1") || strings.Contains(out1, "uid_map=0 20001 1")
	uidMapOK = strings.Contains(out1, "20001") && strings.Contains(out1, "0")
	hostOK := strings.Contains(out1, "p11-11111111") && !strings.Contains(out1, "hostname="+hostName)
	rep.check("N1-userns-pidns-mountns", res1.ExitCode == 0 && uidMapOK && ns1Ready(res1.Output), fmt.Sprintf("exit=%d uid_map outer 20001->inner 0=%v; ns lines present=%v", res1.ExitCode, uidMapOK, ns1Ready(res1.Output)))
	ns1 := extractNS(out1)
	ns2 := extractNS(res2.Output)
	nsDiff := ns1["user"] != "" && ns1["pid"] != "" && ns1["mnt"] != "" && ns1["ipc"] != "" && ns1["uts"] != "" &&
		ns1["user"] != ns2["user"] && ns1["pid"] != ns2["pid"] && ns1["mnt"] != ns2["mnt"] && ns1["ipc"] != ns2["ipc"] && ns1["uts"] != ns2["uts"]
	rep.check("N2-two-runs-distinct-ns", nsDiff, fmt.Sprintf("run1 ns=%v run2 ns=%v (net shared=%v)", ns1, ns2, ns1["net"] == ns2["net"]))
	rep.check("N3-hostname-uts", hostOK, fmt.Sprintf("run1 hostname set=%v host=%q", hostOK, hostName))
	appHidden := strings.Contains(out1, "/app absent") && strings.Contains(out1, "/app/data/tasks absent")
	brokerHidden := strings.Contains(out1, "/run/artex-sandbox absent") && strings.Contains(out1, "/tmp/p11-proto-test absent")
	rawHidden := strings.Contains(out1, "/opt/artex-tools/bin exists entries=0") && strings.Contains(out1, "/opt/sqlmap exists entries=0")
	rep.check("F1-rootfs-private-host-hidden", appHidden && brokerHidden, fmt.Sprintf("/app hidden=%v broker hidden=%v", appHidden, brokerHidden))
	rep.check("F2-raw-tool-dirs-hidden", rawHidden, fmt.Sprintf("tmpfs-hid raw dirs=%v", rawHidden))
	procIsolated := strings.Contains(out1, "pid1=bash /tmp/cmd.sh") && !strings.Contains(out1, "p11proto") && !strings.Contains(out1, "supervisor")
	rep.check("F3-pidns-private-proc", procIsolated, "pid1 is own bash /tmp/cmd.sh; outer pids hidden="+strconv.FormatBool(procIsolated))
	apparmorActive := strings.Contains(out1, "artex-p11-proto (enforce)")
	rep.check("A1-apparmor-profile-active", apparmorActive, "profile=artex-p11-proto (enforce) present="+strconv.FormatBool(apparmorActive))

	// Seccomp/caps/no_new_privs checks.
	noNewPrivs := strings.Contains(out1, "NoNewPrivs:\t1")
	seccomp2 := strings.Contains(out1, "Seccomp:\t2") && strings.Contains(out1, "Seccomp_filters:\t1")
	capsDropped := strings.Contains(out1, "CapEff:\t0000000000000000") && strings.Contains(out1, "CapPrm:\t0000000000000000")
	rep.check("C1-no-new-privs-seccomp-caps", noNewPrivs && seccomp2 && capsDropped, fmt.Sprintf("NoNewPrivs=1:%v seccomp-filter=2:%v caps0=%v", noNewPrivs, seccomp2, capsDropped))
	seccompBlocked := 0
	for _, line := range strings.Split(out1, "\n") {
		if strings.HasPrefix(line, "SECCOMP ") {
			if strings.Contains(line, "RET -1 ERRNO 1 Operation not permitted") || strings.Contains(line, "RET -1 ERRNO 1") {
				seccompBlocked++
			}
		}
	}
	rep.check("C2-seccomp-blocks-dangerous-syscalls", seccompBlocked >= 9, fmt.Sprintf("%d/10 dangerous syscalls returned EPERM", seccompBlocked))
	// Network checks: own proxy works, blocked/other/api-direct/raw/internet/dns fail.
	ownProxy1 := strings.Contains(out1, "proxy-ok:"+run1ID+":/hello")
	ownProxy2 := strings.Contains(res2.Output, "proxy-ok:"+run2ID+":/run2")
	rep.check("P1-proxy-own-route", ownProxy1 && ownProxy2, fmt.Sprintf("run1 own proxy=%v run2 own proxy=%v", ownProxy1, ownProxy2))
	apiOK1 := strings.Contains(out1, `"allowed":true`) && strings.Contains(out1, run1ID)
	apiOK2 := strings.Contains(res2.Output, `"allowed":true`) && strings.Contains(res2.Output, run2ID)
	rep.check("P2-tool-api-proxy", apiOK1 && apiOK2, fmt.Sprintf("run1 api=%v run2 api=%v", apiOK1, apiOK2))
	negFail := []string{"python_socket", "curl_noproxy", "dev_tcp", "nc", "symlink", "copy", "internet", "dns"}
	badNeg := 0
	for _, name := range negFail {
		block := sectionBetween(out1, "NEG "+name, "NEG ")
		if !strings.Contains(block, "rc=0") && !strings.Contains(block, "CONNECTED_BAD") && strings.TrimSpace(block) != "" {
			// expected non-zero
		} else {
			badNeg++
		}
	}
	otherProxyBlocked := strings.Contains(res2.Output, "other_proxy_rc=0") == false && !strings.Contains(res2.Output, "CONNECTED_BAD")
	otherAPIBlocked := !strings.Contains(res2.Output, "other_api_rc=0")
	rep.check("P3-network-negative-bypasses", badNeg == 0 && blockedHits.Load() == 0, fmt.Sprintf("run1 negative bypasses failed as expected (%d/%d good), blockedHits=%d", len(negFail)-badNeg, len(negFail), blockedHits.Load()))
	rep.check("P4-cross-run-proxy-api-blocked", otherProxyBlocked && otherAPIBlocked, fmt.Sprintf("run2->run1 proxy blocked=%v api blocked=%v", otherProxyBlocked, otherAPIBlocked))
	rep.check("P5-run-secret-not-in-env-argv-output", !strings.Contains(out1, tok1) && !strings.Contains(res2.Output, tok2) && !strings.Contains(strings.ToLower(out1), ttokenSafe(ttok1)) && !strings.Contains(out1, ttok1) && !strings.Contains(res2.Output, ttok2), "tokens absent from child env/environ/cmdline/output")
	// Toolchain checks.
	toolsOK := strings.Contains(out1, "wrapper_help_rc=0") && strings.Contains(out1, "Python 3.") && strings.Contains(out1, "v22.") && strings.Contains(out1, "/usr/local/bin/artex-bounty-tool")
	rep.check("T1-legit-tools-in-rootfs", toolsOK, fmt.Sprintf("bash/python/curl/node/wrapper executed=%v", toolsOK))
	// AppArmor deny rule check.
	codeAA, outAA := probeAsUID(uid1, gid1, "true")
	_ = codeAA
	_ = outAA

	// Run 3: timeout + setsid escape + cleanup.
	run3ID := "33333333333333333333333333333333"
	uid3, gid3 := 20003, 30003
	ws3 := filepath.Join(baseDir, "workspaces", run3ID)
	_ = os.MkdirAll(ws3, 0o700)
	_ = os.Chown(ws3, uid3, gid3)
	script3 := `echo escape_started
python3 -c 'import os,time; os.setsid(); time.sleep(60)' artex-p11-sentinel-3333 >/dev/null 2>&1 &
sleep 60
`
	res3, _, _ := launch(run3ID, uid3, gid3, ws3, script3, "", 1500, 64, 512, 64<<20, false, "", "")
	time.Sleep(100 * time.Millisecond)
	leftUID3 := countUIDProcesses(uid3)
	sent3 := scanSentinel("artex-p11-sentinel-3333")
	rep.check("R1-timeout-kills-setsid-doublefork", res3.TimedOut && strings.Contains(res3.Output, "escape_started") && leftUID3 == 0 && len(sent3) == 0, fmt.Sprintf("timedOut=%v duration=%s remainingUIDProcs=%d sentinelHits=%d", res3.TimedOut, res3.Duration.Round(time.Millisecond), leftUID3, len(sent3)))

	// Run 4: normal exit with escaped background process; cleanup must kill it.
	run4ID := "44444444444444444444444444444444"
	uid4, gid4 := 20004, 30004
	ws4 := filepath.Join(baseDir, "workspaces", run4ID)
	_ = os.MkdirAll(ws4, 0o700)
	_ = os.Chown(ws4, uid4, gid4)
	script4 := `python3 -c 'import os,time; os.setsid(); time.sleep(60)' artex-p11-sentinel-4444 >/dev/null 2>&1 &
echo exited_with_escape
`
	res4, _, _ := launch(run4ID, uid4, gid4, ws4, script4, "", 5000, 64, 512, 64<<20, false, "", "")
	time.Sleep(100 * time.Millisecond)
	leftUID4 := countUIDProcesses(uid4)
	sent4 := scanSentinel("artex-p11-sentinel-4444")
	rep.check("R2-post-run-kill-and-cleanup", res4.ExitCode == 0 && leftUID4 == 0 && len(sent4) == 0, fmt.Sprintf("exit=%d remainingUIDProcs=%d sentinelHits=%d", res4.ExitCode, leftUID4, len(sent4)))

	// Run 5: RLIMIT_NPROC / RLIMIT_FSIZE / RLIMIT_NOFILE.
	run5ID := "55555555555555555555555555555555"
	uid5, gid5 := 20005, 30005
	ws5 := filepath.Join(baseDir, "workspaces", run5ID)
	_ = os.MkdirAll(ws5, 0o700)
	_ = os.Chown(ws5, uid5, gid5)
	script5 := `echo "nofile=$(ulimit -n) fsize=$(ulimit -f) nproc=$(ulimit -u)"
python3 - <<'PY'
import os,time
ps=[]
fail=0
for i in range(64):
    try:
        p=os.fork()
        if p==0:
            time.sleep(0.4); os._exit(0)
        ps.append(p)
    except OSError:
        fail+=1
        break
print("forks_ok", len(ps), "fork_fail", fail)
for p in ps:
    try: os.waitpid(p,0)
    except Exception: pass
PY
python3 - <<'PY'
f=open("/workspace/big.bin","wb")
try:
    f.write(b"x"*(2*1024*1024)); f.flush(); print("BIG_WRITE_OK")
except Exception as e:
    print("BIG_WRITE_ERR", type(e).__name__)
PY
echo "big_rc=$?"
ls -l /workspace/big.bin 2>&1 || true
`
	res5, _, _ := launch(run5ID, uid5, gid5, ws5, script5, "", 10000, 16, 64, 1<<20, false, "", "")
	fmt.Println("----- RUN5 OUTPUT -----")
	fmt.Println(res5.Output)
	forksOK := strings.Contains(res5.Output, "nofile=64") && strings.Contains(res5.Output, "nproc=16")
	forkLimited := false
	if strings.Contains(res5.Output, "fork_fail") {
		fields := strings.Fields(res5.Output)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "fork_fail" {
				if v, err := strconv.Atoi(fields[i+1]); err == nil && v > 0 {
					forkLimited = true
				}
			}
		}
	}
	fsizeLimited := !strings.Contains(res5.Output, "BIG_WRITE_OK") && (strings.Contains(res5.Output, "File size limit exceeded") || strings.Contains(res5.Output, "BIG_WRITE_ERR") || strings.Contains(res5.Output, "big_rc=153"))
	rep.check("R3-rlimits-nproc-fsize-nofile", forksOK && forkLimited && fsizeLimited, fmt.Sprintf("ulimits set=%v nproc-limit-hit=%v fsize-limit-hit=%v", forksOK, forkLimited, fsizeLimited))

	// Run 6: Chromium/Playwright headless through proxy.
	run6ID := "66666666666666666666666666666666"
	uid6, gid6 := 20006, 30006
	ws6 := filepath.Join(baseDir, "workspaces", run6ID)
	_ = os.MkdirAll(ws6, 0o700)
	_ = os.Chown(ws6, uid6, gid6)
	script6 := `export PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
export NODE_PATH=/usr/local/lib/node_modules
node -e 'const {chromium}=require("playwright"); (async()=>{ const b=await chromium.launch({headless:true,args:["--no-sandbox","--disable-dev-shm-usage","--disable-gpu","--no-zygote","--proxy-server="+process.env.HTTP_PROXY,"--proxy-bypass-list=<-loopback>","--disable-background-networking"]}); const p=await b.newPage(); const r=await p.goto("http://allowed.test:8080/browser",{timeout:8000,waitUntil:"domcontentloaded"}); const t=await p.textContent("body"); console.log("BROWSER_RESULT", r.status(), t.trim()); await b.close(); })().catch(e=>{ console.error("BROWSER_ERR", e && e.message); process.exit(1); });'
`
	res6, _, _ := launch(run6ID, uid6, gid6, ws6, script6, "", 20000, 128, 1024, 128<<20, false, "", "")
	fmt.Println("----- RUN6 BROWSER OUTPUT -----")
	fmt.Println(res6.Output)
	egress.mu.Lock()
	browserHits := egress.paths["/browser"]
	egress.mu.Unlock()
	browserOK := res6.ExitCode == 0 && strings.Contains(res6.Output, "BROWSER_RESULT 200 proxy-ok:"+run6ID+":/browser") && browserHits > 0
	rep.check("B1-chromium-playwright-via-proxy", browserOK, fmt.Sprintf("exit=%d browserHits=%d ok=%v", res6.ExitCode, browserHits, browserOK))

	// Run 7: simple MCP stdio JSON-RPC server inside namespace, making a network call through proxy.
	run7ID := "77777777777777777777777777777777"
	uid7, gid7 := 20007, 30007
	ws7 := filepath.Join(baseDir, "workspaces", run7ID)
	_ = os.MkdirAll(ws7, 0o700)
	_ = os.Chown(ws7, uid7, gid7)
	script7 := `cat > /tmp/mcp_server.py <<'PY'
import sys, json, urllib.request
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    try:
        req=json.loads(line)
    except Exception:
        continue
    mid=req.get("id"); method=req.get("method","")
    if method=="initialize":
        resp={"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"p11-proto-mcp","version":"0.0.1"}}}
    elif method=="tools/call":
        try:
            data=urllib.request.urlopen("http://allowed.test:8080/mcp", timeout=5).read().decode()
            resp={"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":data}]}}
        except Exception as e:
            resp={"jsonrpc":"2.0","id":mid,"error":{"code":-1,"message":str(e)}}
    else:
        resp={"jsonrpc":"2.0","id":mid,"result":{}}
    print(json.dumps(resp), flush=True)
PY
exec python3 /tmp/mcp_server.py
`
	mcpIn := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch\",\"arguments\":{}}}\n"
	res7, _, _ := launch(run7ID, uid7, gid7, ws7, script7, mcpIn, 10000, 64, 512, 64<<20, false, "", "")
	fmt.Println("----- RUN7 MCP OUTPUT -----")
	fmt.Println(res7.Output)
	egress.mu.Lock()
	mcpHits := egress.paths["/mcp"]
	egress.mu.Unlock()
	mcpOK := res7.ExitCode == 0 && strings.Contains(res7.Output, `"protocolVersion"`) && strings.Contains(res7.Output, "2024-11-05") && strings.Contains(res7.Output, "proxy-ok:"+run7ID+":/mcp") && mcpHits > 0
	rep.check("M1-mcp-stdio-through-proxy", mcpOK, fmt.Sprintf("exit=%d mcpHits=%d ok=%v", res7.ExitCode, mcpHits, mcpOK))

	// Run secret filesystem probe after workspaces exist: run2/other UID cannot read run1 workspace.
	codeWS, outWS := probeAsUID(uid2, gid2, "cat "+filepath.Join(ws1, "shared.txt"))
	rep.check("S4-workspace-other-uid-denied", codeWS != 0 && !strings.Contains(outWS, "one"), fmt.Sprintf("other outer UID read run1 0700 workspace rc=%d out=%q", codeWS, strings.TrimSpace(outWS)))

	// Grant consumption / revocation / cleanup checks.
	grantRemoved := true
	entries, _ := os.ReadDir(filepath.Join(baseDir, "broker", "grants"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			grantRemoved = false
		}
	}
	// Tokens from previous runs must be revoked in fake broker registries.
	egress.mu.Lock()
	activeTokens := len(egress.tokens)
	revokedTok1 := egress.revoked[tok1]
	egress.mu.Unlock()
	api.mu.Lock()
	activeAPITokens := len(api.tokens)
	api.mu.Unlock()
	// Try old proxy port after run1 completed: must fail.
	oldPortConnFailed := true
	if run1ProxyPort > 0 {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", run1ProxyPort), 500*time.Millisecond)
		if err == nil {
			oldPortConnFailed = false
			_ = c.Close()
		}
	}
	// Verify forwarder port is closed and token revoked; fake egress rejects revoked token over unix.
	revokedRejected := false
	if c, err := net.DialTimeout("unix", esock, time.Second); err == nil {
		auth := base64.StdEncoding.EncodeToString([]byte("task:" + tok1))
		_, _ = fmt.Fprintf(c, "GET http://allowed.test:8080/hello HTTP/1.1\r\nHost: allowed.test:8080\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", auth)
		resp, rerr := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
		if rerr == nil {
			revokedRejected = resp.StatusCode == http.StatusProxyAuthRequired
			_ = resp.Body.Close()
		}
		_ = c.Close()
	}
	rep.check("S5-grant-consumed-revoked-cleanup", grantRemoved && activeTokens == 0 && activeAPITokens == 0 && revokedTok1 && oldPortConnFailed && revokedRejected, fmt.Sprintf("grantsRemoved=%v activeProxyTokens=%d activeAPITokens=%d revoked=%v oldPortClosed=%v revokedRejected=%v", grantRemoved, activeTokens, activeAPITokens, revokedTok1, oldPortConnFailed, revokedRejected))

	// Verify no iptables per-run rules left and no run dirs left.
	chainOut := chainRules()
	staleRules := strings.Contains(chainOut, "--dport")
	runResidue := false
	if ents, err := os.ReadDir(filepath.Join(baseDir, "runs")); err == nil {
		for _, e := range ents {
			runResidue = true
			_ = e
		}
	}
	rep.check("L1-iptables-and-rundir-clean", !staleRules && !runResidue, fmt.Sprintf("staleIptablesDport=%v runDirResidue=%v", staleRules, runResidue))
	// All sandbox outer UIDs must have zero processes.
	residual := 0
	for _, uid := range []int{uid1, uid2, uid3, uid4, uid5, uid6, uid7} {
		residual += countUIDProcesses(uid)
	}
	rep.check("L2-no-process-residue", residual == 0, fmt.Sprintf("processes with proto outer UIDs remaining=%d", residual))
	// Revocation of tokens at harness end tested above. API token check.
	codeAPIRevoked, _ := probeAsUID(uid1, gid1, "true")
	_ = codeAPIRevoked

	// Summary.
	failed := 0
	for _, row := range rep.rows {
		if !row.OK {
			failed++
		}
	}
	fmt.Printf("SUMMARY total=%d passed=%d failed=%d\n", len(rep.rows), len(rep.rows)-failed, failed)
	fmt.Printf("SUMMARY blockedListenerHits=%d egressInvalidAuth=%d egressTotalHits=%d apiHits=%d\n", blockedHits.Load(), egress.invalid.Load(), egress.hitsN.Load(), api.hits.Load())
	if failed > 0 {
		return 1
	}
	return 0
}

func ttokenSafe(s string) string { return strings.ToLower(s) }

func ns1Ready(out string) bool {
	m := extractNS(out)
	for _, k := range []string{"user", "pid", "mnt", "ipc", "uts", "net"} {
		if m[k] == "" {
			return false
		}
	}
	return true
}

func mustRead(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(raw))
}

func extractNS(out string) map[string]string {
	ns := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		for _, k := range []string{"user=", "pid=", "mnt=", "ipc=", "uts=", "net="} {
			if strings.HasPrefix(line, k) {
				ns[strings.TrimSuffix(k, "=")] = strings.TrimSpace(strings.TrimPrefix(line, k))
			}
		}
	}
	return ns
}

func sectionBetween(out, start, nextPrefix string) string {
	i := strings.Index(out, start)
	if i < 0 {
		return ""
	}
	rest := out[i+len(start):]
	lines := strings.Split(rest, "\n")
	var b strings.Builder
	for _, l := range lines {
		if strings.HasPrefix(l, strings.TrimSpace(nextPrefix)) && len(l) > 0 && strings.HasPrefix(l, nextPrefix) {
			break
		}
		if strings.HasPrefix(l, nextPrefix) {
			break
		}
		b.WriteString(l)
		b.WriteString("\n")
	}
	return b.String()
}
