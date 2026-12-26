package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"golang.org/x/sys/unix"
)

var (
	adUsernameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
	adDomainRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	adHashRe        = regexp.MustCompile(`^[A-Fa-f0-9]{32}(:[A-Fa-f0-9]{32})?$`)
	nmapPortsRe     = regexp.MustCompile(`^[0-9][0-9,\-]{0,199}$`)
	nmapScriptRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	certipyNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$`)
	artifactNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	adProtocolList  = map[string]string{"smb": "smb", "ldap": "ldap", "winrm": "winrm", "mssql": "mssql", "ssh": "ssh", "ftp": "ftp", "rdp": "rdp", "wmi": "wmi", "nfs": "nfs", "vnc": "vnc"}
	impacketScripts = map[string]string{
		"secretsdump": "secretsdump", "psexec": "psexec", "smbexec": "smbexec",
		"wmiexec": "wmiexec", "atexec": "atexec", "dcomexec": "dcomexec",
		"lookupsid": "lookupsid", "getadusers": "GetADUsers", "getuserspns": "GetUserSPNs",
		"getnpusers": "GetNPUsers", "finddelegation": "findDelegation",
		"getlapspassword": "GetLAPSPassword", "gettgt": "getTGT", "smbclient": "smbclient",
	}
	impacketExecScripts = map[string]bool{
		"psexec": true, "smbexec": true, "wmiexec": true, "atexec": true, "dcomexec": true,
	}
	bloodhoundCollections = map[string]string{
		"all": "All", "dconly": "DCOnly", "default": "Default", "group": "Group",
		"localadmin": "LocalAdmin", "rdp": "RDP", "session": "Session", "trusts": "Trusts",
		"acl": "ACL", "container": "Container", "computer": "Computer", "objectprops": "ObjectProps",
		"loggedon": "LoggedOn", "spntargets": "SPNTargets", "gpolocalgroup": "GPOLocalGroup",
	}
)

// resolveToolchainBinaryPath maps wrapper names to hidden/pinned binaries.
// Existing recon tools keep the historical /opt/artex-tools/bin/<tool> lookup;
// P11 hidden-binary tests can override toolchainBinDir.
// nmapAllowedScripts is an explicit host-scoped NSE allowlist. Categories,
// broadcast/discovery/targets scripts, brute force and dns-* scripts are never
// accepted because nmap runs server-side outside the pinned egress proxy and
// those scripts could generate traffic outside the validated target host.
var nmapAllowedScripts = map[string]bool{
	"http-title": true, "http-headers": true, "http-enum": true, "http-methods": true,
	"http-auth-finder": true, "http-server-header": true, "http-git": true,
	"http-config-backup": true, "http-robots.txt": true, "http-xssed": true,
	"smb-os-discovery": true, "smb-enum-shares": true, "smb-enum-users": true,
	"smb-security-mode": true, "smb2-security-mode": true, "smb2-time": true,
	"smb2-capabilities": true,
	"ssh-hostkey":       true, "ssh-auth-methods": true, "sshv1": true, "ssh2-enum-algos": true,
	"ssl-cert": true, "ssl-date": true, "ssl-enum-ciphers": true, "ssl-known-key": true,
	"tls-alpn": true, "tls-nextprotoneg": true,
	"rdp-enum-encryption": true, "rdp-ntlm-info": true,
	"ldap-rootdse": true, "ldap-search": true,
	"ms-sql-info": true, "ms-sql-ntlm-info": true, "ms-sql-config": true,
	"mysql-info": true,
	"nfs-ls":     true, "nfs-showmount": true, "nfs-statfs": true,
	"ftp-anon": true, "ftp-syst": true, "ftp-vsftpd-backdoor": true,
	"snmp-info": true, "snmp-sysdescr": true, "vnc-info": true,
}

var nmapAllowedScriptPrefixes = []string{"http-vuln-", "smb-vuln-"}

func nmapScriptAllowed(name string) bool {
	if !nmapScriptRe.MatchString(name) {
		return false
	}
	if nmapAllowedScripts[name] {
		return true
	}
	for _, p := range nmapAllowedScriptPrefixes {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return true
		}
	}
	return false
}

func resolveToolchainBinaryPath(tool string, req toolchainExecRequest) (string, error) {
	check := func(p string) (string, error) {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			return "", errors.New("binary unavailable")
		}
		return p, nil
	}
	if tool == "sqlmap" {
		if p, err := check("/opt/artex-tools/bin/sqlmap"); err == nil {
			return p, nil
		}
		if p, err := check("/opt/sqlmap/sqlmap.py"); err == nil {
			return p, nil
		}
		return "", errors.New("sqlmap unavailable")
	}
	name := tool
	switch tool {
	case "nmap":
		if p, err := check(filepath.Join(toolchainBinDir, "nmap")); err == nil {
			return p, nil
		}
		if p, err := check("/usr/bin/nmap"); err == nil {
			return p, nil
		}
		return "", errors.New("nmap unavailable")
	case "nxc", "netexec":
		for _, cand := range []string{"nxc", "netexec"} {
			if p, err := check(filepath.Join(toolchainBinDir, cand)); err == nil {
				return p, nil
			}
		}
		return "", errors.New("nxc unavailable")
	case "impacket":
		script, err := resolveImpacketScript(req.Script)
		if err != nil {
			return "", err
		}
		return check(filepath.Join(toolchainBinDir, "impacket-"+script))
	case "certipy":
		return check(filepath.Join(toolchainBinDir, "certipy"))
	case "bloodhound", "bloodhound-python", "bloodhound-ce-python":
		for _, cand := range []string{"bloodhound-python", "bloodhound-ce-python"} {
			if p, err := check(filepath.Join(toolchainBinDir, cand)); err == nil {
				return p, nil
			}
		}
		return "", errors.New("bloodhound-python unavailable")
	case "enum4linux", "enum4linux-ng":
		return check(filepath.Join(toolchainBinDir, "enum4linux-ng"))
	}
	return check(filepath.Join(toolchainBinDir, name))
}

func resolveImpacketScript(raw string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return "", errors.New("impacket script is required")
	}
	script, ok := impacketScripts[key]
	if !ok {
		return "", errors.New("unsupported impacket script")
	}
	return script, nil
}

func requireSecretKeys(secrets map[string]string, allowed ...string) error {
	if len(secrets) == 0 {
		return nil
	}
	ok := map[string]bool{}
	for _, k := range allowed {
		ok[k] = true
	}
	for k := range secrets {
		if !ok[k] {
			return fmt.Errorf("unsupported secret key %q for this wrapper", k)
		}
	}
	return nil
}

func validADUsername(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || !adUsernameRe.MatchString(v) {
		return "", errors.New("invalid AD username")
	}
	return v, nil
}

func validADDomain(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("AD domain is required")
	}
	if !adDomainRe.MatchString(v) || strings.Contains(v, "..") || strings.HasPrefix(v, "-") || strings.HasSuffix(v, "-") {
		return "", errors.New("invalid AD domain")
	}
	return v, nil
}

func validCommandArg(raw string) (string, error) {
	if len(raw) > 500 {
		return "", errors.New("command too long (max 500)")
	}
	for _, r := range raw {
		if r == 0 || r == '\n' || r == '\r' || r < 0x20 || r == 0x7f {
			return "", errors.New("invalid command characters")
		}
	}
	return raw, nil
}

func validSecretValue(raw string, max int) error {
	if len(raw) > max {
		return errors.New("secret value too long")
	}
	for _, r := range raw {
		if r == 0 {
			return errors.New("invalid secret value")
		}
	}
	return nil
}

// validImpacketPassword rejects characters that would be misparsed inside the
// impacket target spec `domain/user:password@host` (use pass-the-hash or a
// password without these delimiters instead).
func validImpacketPassword(pw string) error {
	if pw == "" {
		return errors.New("empty password")
	}
	for _, r := range pw {
		if r == '@' || r == ':' || r == '/' || r == '\\' || r == ' ' || r == '\t' || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return errors.New("impacket password contains unsupported delimiter/whitespace (use a hash secret or a credential without @ : / whitespace)")
		}
	}
	return nil
}

func adAuthArgs(secrets map[string]string, userSpec string, pwFlag, hashFlag string) ([]string, error) {
	pw := secrets["password"]
	hash := secrets["hash"]
	if pw != "" && hash != "" {
		return nil, errors.New("provide either password or hash secret, not both")
	}
	if pw != "" {
		if err := validSecretValue(pw, 4096); err != nil {
			return nil, err
		}
		if pwFlag == "" {
			return nil, errors.New("password authentication is not supported by this wrapper action")
		}
		return []string{pwFlag, pw}, nil
	}
	if hash != "" {
		if !adHashRe.MatchString(hash) {
			return nil, errors.New("hash secret must be NTLM hex (32) or LM:NT (32:32)")
		}
		if hashFlag == "" {
			return nil, errors.New("hash authentication is not supported by this wrapper action")
		}
		return []string{hashFlag, hash}, nil
	}
	return nil, errors.New("a vault password or hash secret ref is required")
}

func (s *Server) buildADNetworkArgv(ctx context.Context, tool, action string, pol *egress.Policy, req toolchainExecRequest, target, mode string, secrets map[string]string) ([]string, string, bool, error) {
	_ = action
	switch tool {
	case "nmap":
		if err := requireSecretKeys(secrets); err != nil {
			return nil, "", false, err
		}
		host, err := normalizeToolchainHost(target, false)
		if err != nil {
			return nil, "", false, errors.New("invalid nmap target host")
		}
		if err := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		args := []string{"-Pn", "-n", "-oX", "-"}
		if strings.TrimSpace(req.Ports) != "" {
			ports := strings.TrimSpace(req.Ports)
			if !nmapPortsRe.MatchString(ports) {
				return nil, "", false, errors.New("invalid nmap ports specification")
			}
			args = append(args, "-p", ports)
		} else if req.TopPorts > 0 {
			if req.TopPorts > 65535 {
				return nil, "", false, errors.New("invalid nmap top_ports")
			}
			args = append(args, "--top-ports", strconv.Itoa(req.TopPorts))
		}
		if req.ServiceDetect {
			args = append(args, "-sV")
		}
		if scripts := strings.TrimSpace(req.Scripts); scripts != "" {
			parts := strings.Split(scripts, ",")
			if len(parts) > 10 {
				return nil, "", false, errors.New("too many nmap scripts (max 10)")
			}
			clean := make([]string, 0, len(parts))
			for _, p := range parts {
				p = strings.ToLower(strings.TrimSpace(p))
				if !nmapScriptAllowed(p) {
					return nil, "", false, errors.New("unsupported nmap script (host-scoped allowlist only)")
				}
				clean = append(clean, p)
			}
			args = append(args, "--script", strings.Join(clean, ","))
		}
		args = append(args, host)
		return args, "", false, nil

	case "nxc", "netexec":
		if err := requireSecretKeys(secrets, "password", "hash"); err != nil {
			return nil, "", false, err
		}
		proto, ok := adProtocolList[strings.ToLower(strings.TrimSpace(req.Protocol))]
		if !ok {
			return nil, "", false, errors.New("unsupported nxc protocol")
		}
		host, err := normalizeToolchainHost(target, false)
		if err != nil {
			return nil, "", false, errors.New("invalid nxc target host")
		}
		if err := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		args := []string{proto, host}
		username := strings.TrimSpace(req.Username)
		if username != "" {
			u, uerr := validADUsername(username)
			if uerr != nil {
				return nil, "", false, uerr
			}
			args = append(args, "-u", u)
		}
		if strings.TrimSpace(req.Domain) != "" {
			d, derr := validADDomain(req.Domain)
			if derr != nil {
				return nil, "", false, derr
			}
			args = append(args, "-d", d)
		}
		if len(secrets) > 0 {
			if username == "" {
				return nil, "", false, errors.New("username is required to use password/hash authentication")
			}
			auth, aerr := adAuthArgs(secrets, username, "-p", "-H")
			if aerr != nil {
				return nil, "", false, aerr
			}
			args = append(args, auth...)
		}
		if strings.TrimSpace(req.DCIP) != "" {
			dc, derr := normalizeToolchainHost(strings.TrimSpace(req.DCIP), false)
			if derr != nil {
				return nil, "", false, errors.New("invalid dc_ip")
			}
			if derr := s.checkDirectToolchainHost(ctx, pol, mode, dc, "", ""); derr != nil {
				return nil, "", false, derr
			}
			args = append(args, "--dc-ip", dc)
		}
		if strings.TrimSpace(req.Command) != "" {
			cmd, cerr := validCommandArg(req.Command)
			if cerr != nil {
				return nil, "", false, cerr
			}
			args = append(args, "-x", cmd)
		}
		return args, "", false, nil

	case "impacket":
		if err := requireSecretKeys(secrets, "password", "hash"); err != nil {
			return nil, "", false, err
		}
		script, err := resolveImpacketScript(req.Script)
		if err != nil {
			return nil, "", false, err
		}
		host, herr := normalizeToolchainHost(target, false)
		if herr != nil {
			return nil, "", false, errors.New("invalid impacket target host")
		}
		if serr := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); serr != nil {
			return nil, "", false, serr
		}
		user, uerr := validADUsername(req.Username)
		if uerr != nil {
			return nil, "", false, errors.New("valid username is required for impacket")
		}
		if strings.ContainsAny(user, ":@") {
			return nil, "", false, errors.New("impacket username must not contain ':' or '@'; use the domain field")
		}
		domain := ""
		if strings.TrimSpace(req.Domain) != "" {
			d, derr := validADDomain(req.Domain)
			if derr != nil {
				return nil, "", false, derr
			}
			domain = d
		}
		args := []string{}
		if strings.TrimSpace(req.DCIP) != "" {
			dc, derr := normalizeToolchainHost(strings.TrimSpace(req.DCIP), false)
			if derr != nil {
				return nil, "", false, errors.New("invalid dc_ip")
			}
			if derr := s.checkDirectToolchainHost(ctx, pol, mode, dc, "", ""); derr != nil {
				return nil, "", false, derr
			}
			args = append(args, "-dc-ip", dc)
		}
		pw := secrets["password"]
		hash := secrets["hash"]
		if pw != "" && hash != "" {
			return nil, "", false, errors.New("provide either password or hash secret, not both")
		}
		prefix := user
		if domain != "" {
			prefix = domain + "/" + user
		}
		var targetSpec string
		if hash != "" {
			if !adHashRe.MatchString(hash) {
				return nil, "", false, errors.New("hash secret must be NTLM hex (32) or LM:NT (32:32)")
			}
			args = append(args, "-hashes", hash)
			targetSpec = prefix + "@" + host
		} else if pw != "" {
			if err := validSecretValue(pw, 4096); err != nil {
				return nil, "", false, err
			}
			if err := validImpacketPassword(pw); err != nil {
				return nil, "", false, err
			}
			targetSpec = prefix + ":" + pw + "@" + host
		} else {
			return nil, "", false, errors.New("a vault password or hash secret ref is required for impacket")
		}
		args = append(args, targetSpec)
		if cmd := strings.TrimSpace(req.Command); cmd != "" {
			c, cerr := validCommandArg(cmd)
			if cerr != nil {
				return nil, "", false, cerr
			}
			if script == "smbclient" && !strings.HasPrefix(strings.ToLower(c), "ls") && !strings.Contains(c, " ") {
				return nil, "", false, errors.New("unsupported smbclient command")
			}
			args = append(args, c)
		} else if impacketExecScripts[strings.ToLower(script)] {
			return nil, "", false, errors.New("command is required for impacket execution scripts")
		}
		return args, "", false, nil

	case "certipy":
		if err := requireSecretKeys(secrets, "password", "hash"); err != nil {
			return nil, "", false, err
		}
		act := strings.ToLower(strings.TrimSpace(req.Action))
		if act == "" {
			act = "find"
		}
		if act != "find" && act != "req" {
			return nil, "", false, errors.New("unsupported certipy action (use find or req)")
		}
		host, herr := normalizeToolchainHost(target, false)
		if herr != nil {
			return nil, "", false, errors.New("invalid certipy dc host")
		}
		if serr := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); serr != nil {
			return nil, "", false, serr
		}
		user, uerr := validADUsername(req.Username)
		if uerr != nil {
			return nil, "", false, errors.New("valid username is required for certipy")
		}
		userSpec := user
		if strings.TrimSpace(req.Domain) != "" {
			d, derr := validADDomain(req.Domain)
			if derr != nil {
				return nil, "", false, derr
			}
			if !strings.Contains(userSpec, "@") {
				userSpec = userSpec + "@" + d
			}
		}
		args := []string{act, "-u", userSpec}
		auth, aerr := adAuthArgs(secrets, userSpec, "-p", "-hashes")
		if aerr != nil {
			return nil, "", false, aerr
		}
		args = append(args, auth...)
		args = append(args, "-dc-ip", host)
		if act == "find" {
			args = append(args, "-stdout")
		} else {
			if strings.TrimSpace(req.CA) == "" || strings.TrimSpace(req.Template) == "" {
				return nil, "", false, errors.New("certipy req requires ca and template")
			}
			ca := strings.TrimSpace(req.CA)
			tpl := strings.TrimSpace(req.Template)
			if !certipyNameRe.MatchString(ca) || !certipyNameRe.MatchString(tpl) {
				return nil, "", false, errors.New("invalid certipy ca/template")
			}
			args = append(args, "-ca", ca, "-template", tpl)
		}
		return args, "", false, nil

	case "bloodhound", "bloodhound-python", "bloodhound-ce-python":
		if err := requireSecretKeys(secrets, "password"); err != nil {
			return nil, "", false, err
		}
		hostRaw := target
		if strings.TrimSpace(req.DCIP) != "" {
			hostRaw = strings.TrimSpace(req.DCIP)
		}
		host, herr := normalizeToolchainHost(hostRaw, false)
		if herr != nil {
			return nil, "", false, errors.New("invalid bloodhound nameserver host")
		}
		if serr := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); serr != nil {
			return nil, "", false, serr
		}
		domain, derr := validADDomain(req.Domain)
		if derr != nil {
			return nil, "", false, derr
		}
		user, uerr := validADUsername(req.Username)
		if uerr != nil {
			return nil, "", false, errors.New("valid username is required for bloodhound")
		}
		pw := secrets["password"]
		if pw == "" {
			return nil, "", false, errors.New("a vault password secret ref is required for bloodhound")
		}
		if err := validSecretValue(pw, 4096); err != nil {
			return nil, "", false, err
		}
		collection := "All"
		if raw := strings.TrimSpace(req.Collection); raw != "" {
			c, ok := bloodhoundCollections[strings.ToLower(raw)]
			if !ok {
				return nil, "", false, errors.New("unsupported bloodhound collection")
			}
			collection = c
		}
		args := []string{"-d", domain, "-u", user, "-p", pw, "-ns", host, "-c", collection, "--zip"}
		return args, "", false, nil

	case "enum4linux", "enum4linux-ng":
		if err := requireSecretKeys(secrets, "password"); err != nil {
			return nil, "", false, err
		}
		host, herr := normalizeToolchainHost(target, false)
		if herr != nil {
			return nil, "", false, errors.New("invalid enum4linux target host")
		}
		if serr := s.checkDirectToolchainHost(ctx, pol, mode, host, "", ""); serr != nil {
			return nil, "", false, serr
		}
		args := []string{"-A"}
		if u := strings.TrimSpace(req.Username); u != "" {
			user, uerr := validADUsername(u)
			if uerr != nil {
				return nil, "", false, uerr
			}
			args = append(args, "-u", user)
			pw := secrets["password"]
			if pw == "" {
				return nil, "", false, errors.New("a vault password secret ref is required when enum4linux username is set")
			}
			if err := validSecretValue(pw, 4096); err != nil {
				return nil, "", false, err
			}
			args = append(args, "-p", pw)
		}
		args = append(args, host)
		return args, "", false, nil
	default:
		return nil, "", false, errors.New("unsupported tool wrapper")
	}
}

type nmapRunXML struct {
	Hosts []nmapHostXML `xml:"host"`
}

type nmapHostXML struct {
	Status    nmapStatusXML `xml:"status"`
	Addresses []nmapAddrXML `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports []nmapPortXML `xml:"ports>port"`
}

type nmapStatusXML struct {
	State string `xml:"state,attr"`
}

type nmapAddrXML struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPortXML struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
	} `xml:"service"`
}

// parseNmapXML converts nmap -oX - output into a compact JSON-friendly summary.
func parseNmapXML(raw string) map[string]any {
	idx := strings.Index(raw, "<nmaprun")
	if idx < 0 {
		return nil
	}
	var run nmapRunXML
	if err := xml.Unmarshal([]byte(raw[idx:]), &run); err != nil {
		return nil
	}
	hosts := make([]map[string]any, 0, len(run.Hosts))
	for _, h := range run.Hosts {
		if len(hosts) >= 512 {
			break
		}
		item := map[string]any{"state": h.Status.State}
		if len(h.Addresses) > 0 {
			item["address"] = h.Addresses[0].Addr
			item["address_type"] = h.Addresses[0].AddrType
		}
		if len(h.Hostnames) > 0 {
			item["hostname"] = h.Hostnames[0].Name
		}
		ports := make([]map[string]any, 0, len(h.Ports))
		for _, p := range h.Ports {
			if len(ports) >= 256 {
				break
			}
			po := map[string]any{
				"port": p.PortID, "protocol": p.Protocol, "state": p.State.State,
			}
			if p.Service.Name != "" {
				po["service"] = p.Service.Name
			}
			if p.Service.Product != "" {
				po["product"] = p.Service.Product
			}
			if p.Service.Version != "" {
				po["version"] = p.Service.Version
			}
			ports = append(ports, po)
		}
		item["ports"] = ports
		hosts = append(hosts, item)
	}
	return map[string]any{"host_count": len(hosts), "hosts": hosts}
}

// saveToolchainArtifacts copies regular files produced by a server-side tool
// (e.g. bloodhound-python zip) into the task workspace artifacts/ directory.
// The workspace is writable by the sandboxed agent, so every path component is
// opened relative to a trusted dir fd with O_NOFOLLOW/O_DIRECTORY and output
// files use O_CREAT|O_EXCL|O_NOFOLLOW (no symlink traversal/TOCTOU overwrite).
// Secret temp files are excluded; saved files are group-readable for the task
// sandbox and returned with size/SHA-256 metadata.
func (s *Server) saveToolchainArtifacts(taskID int64, tmpDir string) []map[string]any {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" || taskID <= 0 || strings.TrimSpace(tmpDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return nil
	}
	tasksDir := filepath.Join(s.m.dir, "tasks")
	if err := os.MkdirAll(tasksDir, 0o711); err != nil {
		return nil
	}
	dirFD, err := unix.Open(tasksDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(dirFD)
	taskName := strconv.FormatInt(taskID, 10)
	taskFD, terr := unix.Openat(dirFD, taskName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(terr, unix.ENOENT) {
		if mkerr := unix.Mkdirat(dirFD, taskName, 0o700); mkerr != nil && !errors.Is(mkerr, unix.EEXIST) {
			return nil
		}
		taskFD, terr = unix.Openat(dirFD, taskName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if terr != nil {
		return nil
	}
	defer unix.Close(taskFD)
	artFD, aerr := unix.Openat(taskFD, "artifacts", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(aerr, unix.ENOENT) {
		if mkerr := unix.Mkdirat(taskFD, "artifacts", 0o750); mkerr != nil && !errors.Is(mkerr, unix.EEXIST) {
			return nil
		}
		artFD, aerr = unix.Openat(taskFD, "artifacts", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if aerr != nil {
		return nil
	}
	defer unix.Close(artFD)
	_ = unix.Fchmod(artFD, 0o2750)

	out := []map[string]any{}
	total := 0
	const maxFile = 16 << 20
	const maxTotal = 32 << 20
	for _, e := range entries {
		if len(out) >= 16 || total >= maxTotal {
			break
		}
		name := e.Name()
		if strings.HasPrefix(name, "secret_") || strings.HasPrefix(name, ".") || !artifactNameRe.MatchString(name) || !strings.HasSuffix(strings.ToLower(name), ".zip") {
			continue
		}
		src := filepath.Join(tmpDir, name)
		info, lerr := os.Lstat(src)
		if lerr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.Size() <= 0 || info.Size() > maxFile || total+int(info.Size()) > maxTotal {
			continue
		}
		data, rerr := os.ReadFile(src)
		if rerr != nil || int64(len(data)) > maxFile {
			continue
		}
		finalName := name
		var f *os.File
		for i := 0; i < 20; i++ {
			if i > 0 {
				finalName = fmt.Sprintf("%s-%d", name, i)
			}
			fd, oerr := unix.Openat(artFD, finalName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o640)
			if oerr != nil {
				if errors.Is(oerr, unix.EEXIST) {
					continue
				}
				f = nil
				break
			}
			_ = unix.Fchmod(fd, 0o640)
			f = os.NewFile(uintptr(fd), finalName)
			break
		}
		if f == nil {
			continue
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			_ = unix.Unlinkat(artFD, finalName, 0)
			continue
		}
		sum := sha256.Sum256(data)
		total += len(data)
		out = append(out, map[string]any{
			"name": finalName, "path": "artifacts/" + finalName,
			"size": len(data), "sha256": hex.EncodeToString(sum[:]),
		})
	}
	return out
}
