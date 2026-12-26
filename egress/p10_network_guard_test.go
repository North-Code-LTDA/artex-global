package egress

import (
	"encoding/json"
	"net"
	"testing"
)

func mustBashInput(t *testing.T, command string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestP10ExtractTargetsExpandedNetworkTools(t *testing.T) {
	extract := func(cmd string) ([]Target, error) {
		return ExtractTargets("Bash", mustBashInput(t, cmd))
	}
	hasHost := func(targets []Target, host string) bool {
		for _, tg := range targets {
			if tg.Host == host {
				return true
			}
		}
		return false
	}
	parsed := []struct {
		cmd  string
		host string
	}{
		{`subfinder -d evil.example -silent`, "evil.example"},
		{`dnsx -d evil.example -a`, "evil.example"},
		{`evil-winrm -i 10.0.0.5 -u admin -p pass`, "10.0.0.5"},
		{`kerbrute userenum --dc dc.evil.example -d evil.example users.txt`, "dc.evil.example"},
		{`kerbrute userenum --dc dc.evil.example -d evil.example users.txt`, "evil.example"},
		{`chisel client evil.example:8080 8080:127.0.0.1:80`, "evil.example"},
		{`nxc smb 10.0.0.5 -u administrator -p pass`, "10.0.0.5"},
		{`netexec smb 10.0.0.5 -u administrator -p pass`, "10.0.0.5"},
		{`impacket-secretsdump DOMAIN/admin:pass@10.0.0.5`, "10.0.0.5"},
		{`secretsdump.py -dc-ip 10.0.0.5 DOMAIN/admin@10.0.0.6`, "10.0.0.5"},
		{`proxychains4 -q curl https://evil.example/`, "evil.example"},
		{`hydra -l admin -P pass.txt 10.0.0.5 ssh`, "10.0.0.5"},
		{`ldapsearch -H ldap://10.0.0.5:389 -D cn=a -w x -b dc=example,dc=com`, "10.0.0.5"},
		{`smbclient //10.0.0.5/share -U user`, "10.0.0.5"},
		{`smbmap -H 10.0.0.5 -u user -p pass`, "10.0.0.5"},
		{`rpcclient -U "" 10.0.0.5`, "10.0.0.5"},
		{`socat TCP:evil.example:443 -`, "evil.example"},
		{`dalfox url https://evil.example/search?q=1`, "evil.example"},
		{`arjun -u https://evil.example/api`, "evil.example"},
		{`gobuster dir -u https://evil.example/ -w common.txt`, "evil.example"},
		{`feroxbuster -u https://evil.example/ -w common.txt`, "evil.example"},
		{`nmap -p 80 10.0.0.5`, "10.0.0.5"},
		{`ligolo-agent -connect evil.example:11601`, "evil.example"},
		{`env -S "subfinder -d evil.example"`, "evil.example"},
		{`env --split-string="dnsx -d evil.example"`, "evil.example"},
		{`env -S"curl https://evil.example/"`, "evil.example"},
		{`timeout 10 env -S "dnsx -d evil.example"`, "evil.example"},
		{`nohup env -S "evil-winrm -i evil.example -u a -p b"`, "evil.example"},
		{`nice -n 5 env -S "kerbrute userenum --dc dc.evil.example -d evil.example users.txt"`, "dc.evil.example"},
		{`stdbuf -o0 env -S "chisel client evil.example:8080 8080:127.0.0.1:80"`, "evil.example"},
		{`sudo -u x env -S "subfinder -d evil.example"`, "evil.example"},
		{`env -i env -S "subfinder -d evil.example"`, "evil.example"},
		{`xargs -n1 env -S "subfinder -d evil.example"`, "evil.example"},
		{`timeout 10 env --split-string="subfinder -d evil.example"`, "evil.example"},
		{`/opt/artex-tools/bin/subfinder -d evil.example -silent`, "evil.example"},
		{`find . -exec /opt/artex-tools/bin/subfinder -d evil.example \;`, "evil.example"},
		{`proxychains4 -q /opt/artex-tools/bin/subfinder -d evil.example`, "evil.example"},
	}
	for _, tc := range parsed {
		targets, err := extract(tc.cmd)
		if err != nil {
			t.Fatalf("ExtractTargets(%q) unexpected error: %v", tc.cmd, err)
		}
		if !hasHost(targets, tc.host) {
			t.Fatalf("ExtractTargets(%q) = %+v, want host %s", tc.cmd, targets, tc.host)
		}
	}
	multi, err := extract(`env -S "subfinder -d a.evil.example && dnsx -d b.evil.example"`)
	if err != nil || !hasHost(multi, "a.evil.example") || !hasHost(multi, "b.evil.example") {
		t.Fatalf("env -S multiple commands targets=%+v err=%v", multi, err)
	}

	// Chain with prefix wrappers/assignments and non-network mentions.
	targets, err := extract(`env -i PATH=/opt/artex-tools/bin timeout 60 nuclei -u https://evil.example/`)
	if err != nil || !hasHost(targets, "evil.example") {
		t.Fatalf("wrapped nuclei targets=%+v err=%v", targets, err)
	}
	if targets, err := extract(`grep nuclei notes.txt`); err != nil || len(targets) != 0 {
		t.Fatalf("benign mention should not be treated as network command: targets=%+v err=%v", targets, err)
	}

	// Recognized network binaries without a determinable target fail closed.
	noTarget := []string{
		`subfinder -dL domains.txt`,
		`dnsx -l hosts.txt`,
		`evil-winrm -u admin -p pass`,
		`chisel server --reverse`,
		`nxc smb -u admin -p pass`,
		`impacket-secretsdump -h`,
		`dalfox file targets.txt`,
		`arjun -w list.txt`,
		`proxychains4 -q`,
		`socat -V`,
		`nxc smb 10.0.0.0/24`,
		`kerbrute userenum users.txt`,
		`busybox sh -c "subfinder -d evil.example"`,
		`sh -c "subfinder -d evil.example"`,
		`awk 'BEGIN{system("subfinder -d evil.example")}'`,
		`awk '{ "subfinder -d evil.example" | getline x }'`,
		`awk 'BEGIN { print "x" | "sh" }'`,
		`awk '@load "filefuncs"'`,
		`eval "subfinder -d evil.example"`,
		`python3 -c "__import__('os').system('subfinder -d evil.example')"`,
		`python3 -c 'print(1)'`,
		`node -e "require('child_process').execSync('subfinder -d evil.example')"`,
		`perl -e 'system("subfinder -d evil.example")'`,
		`ruby -e 'system("subfinder -d evil.example")'`,
		`php -r 'system("subfinder -d evil.example");'`,
		`python3 exploit.py --tool subfinder --domain evil.example`,
		`node scan.js child_process`,
		`timeout 10 env -S`,
		`timeout 10 env --split-string=`,
		`timeout 10 env -S ""`,
		`sudo -u x env -i env -S`,
		`timeout 10 env -S "busybox sh -c 'subfinder -d evil.example'"`,
	}
	for _, cmd := range noTarget {
		if targets, err := extract(cmd); err == nil {
			t.Fatalf("expected fail-closed for %q, got targets=%+v", cmd, targets)
		}
	}
}

func TestP10ExpandedTargetsPolicyScope(t *testing.T) {
	pol := &Policy{Scope: Scope{
		Hosts: []string{"allowed.example"},
		IPs:   []net.IP{net.ParseIP("198.51.100.10")},
	}}
	inScope := []string{
		`subfinder -d allowed.example`,
		`dnsx -d allowed.example`,
		`evil-winrm -i 198.51.100.10 -u admin -p pass`,
		`kerbrute userenum --dc allowed.example -d allowed.example users.txt`,
		`chisel client allowed.example:8080 8080:127.0.0.1:80`,
		`nxc smb 198.51.100.10 -u administrator -p pass`,
		`impacket-secretsdump DOMAIN/admin:pass@198.51.100.10`,
		`dalfox url https://allowed.example/search?q=1`,
		`arjun -u https://allowed.example/api`,
		`env -S "subfinder -d allowed.example"`,
		`/opt/artex-tools/bin/subfinder -d allowed.example`,
		`find . -exec /opt/artex-tools/bin/subfinder -d allowed.example \;`,
		`timeout 10 env -S "subfinder -d allowed.example"`,
		`nohup env -S "dnsx -d allowed.example"`,
		`nice -n 5 env -S "evil-winrm -i allowed.example -u admin -p pass"`,
		`stdbuf -o0 env -S "kerbrute userenum --dc allowed.example -d allowed.example users.txt"`,
		`sudo -u x env -S "chisel client allowed.example:8080 8080:127.0.0.1:80"`,
		`env -i env -S "subfinder -d allowed.example"`,
		`xargs -n1 env -S "subfinder -d allowed.example"`,
	}
	outOfScope := []string{
		`subfinder -d evil.example`,
		`dnsx -d evil.example`,
		`evil-winrm -i 10.0.0.5 -u admin -p pass`,
		`kerbrute userenum --dc dc.evil.example -d evil.example users.txt`,
		`chisel client evil.example:8080 8080:127.0.0.1:80`,
		`nxc smb 10.0.0.5 -u administrator -p pass`,
		`impacket-secretsdump DOMAIN/admin:pass@10.0.0.5`,
		`dalfox url https://evil.example/search?q=1`,
		`arjun -u https://evil.example/api`,
		`proxychains4 -q curl https://evil.example/`,
		`smbclient //10.0.0.5/share -U user`,
		`hydra -l admin -P pass.txt 10.0.0.5 ssh`,
		`env -S "subfinder -d evil.example"`,
		`/opt/artex-tools/bin/subfinder -d evil.example`,
		`find . -exec /opt/artex-tools/bin/subfinder -d evil.example \;`,
		`proxychains4 -q /opt/artex-tools/bin/subfinder -d evil.example`,
		`timeout 10 env -S "subfinder -d evil.example"`,
		`nohup env -S "dnsx -d evil.example"`,
		`nice -n 5 env -S "evil-winrm -i evil.example -u admin -p pass"`,
		`stdbuf -o0 env -S "kerbrute userenum --dc dc.evil.example -d evil.example users.txt"`,
		`sudo -u x env -S "chisel client evil.example:8080 8080:127.0.0.1:80"`,
		`env -i env -S "subfinder -d evil.example"`,
		`xargs -n1 env -S "subfinder -d evil.example"`,
	}
	for _, cmd := range inScope {
		targets, err := ExtractTargets("Bash", mustBashInput(t, cmd))
		if err != nil || len(targets) == 0 {
			t.Fatalf("in-scope %q extraction failed: targets=%+v err=%v", cmd, targets, err)
		}
		for _, tg := range targets {
			if err := pol.CheckTargetScope(tg.Host, tg.Path, tg.Raw, nil); err != nil {
				t.Fatalf("in-scope %q target %+v denied: %v", cmd, tg, err)
			}
		}
	}
	for _, cmd := range outOfScope {
		targets, err := ExtractTargets("Bash", mustBashInput(t, cmd))
		if err != nil || len(targets) == 0 {
			t.Fatalf("out-of-scope %q extraction failed (want target for scope denial): targets=%+v err=%v", cmd, targets, err)
		}
		blocked := false
		for _, tg := range targets {
			if pol.CheckTargetScope(tg.Host, tg.Path, tg.Raw, nil) != nil {
				blocked = true
			}
		}
		if !blocked {
			t.Fatalf("out-of-scope %q was not denied by policy: %+v", cmd, targets)
		}
	}
}
