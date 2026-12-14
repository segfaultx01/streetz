package db

import (
	"encoding/json"
	"fmt"
)

var labShellToolAgents = []string{"planner", "worker", "mainagent", "auto", "pentest"}

var labShellTools = []struct{ key, description string }{
	{"sqlmap", "SQL injection detection and exploitation. Needs --batch and --ignore-stdin (Bash has no stdin). The sqlmap skill wrapper (run_sqlmap.py) covers detection, bounded dumps, custom queries and OS commands."},
	{"nuclei", "Template vulnerability scanner, templates in /root/nuclei-templates. Use -no-interactsh -duc -etags dos,headless -jsonl -silent -o nuclei.jsonl; see the nuclei skill. Runs take minutes: pass a long timeout or run in the background."},
	{"httpx", "ProjectDiscovery HTTP probe. httpx -list urls.txt -json -s -sc -cl -td -title -o httpx.jsonl (not the Python library)."},
	{"subfinder", "Passive subdomain enumeration. subfinder -d example.com -silent -all -o subs.txt."},
	{"naabu", "Port scanner. naabu -host <IP> -Pn -top-ports 1000 -silent -json -o ports.jsonl (needs an IP address, not a hostname)."},
	{"katana", "Web crawler. katana -list urls.txt -d 3 -jc -jsonl -silent -or -o katana.jsonl."},
	{"ffuf", "Web fuzzer for paths and parameters. ffuf -u https://host/FUZZ -w wordlist.txt -mc 200,204,301,302,401,403 -ac -noninteractive -s -of json -o ffuf.json."},
	{"dalfox", "XSS scanner with verified findings. dalfox url <URL> -f jsonl -S --no-color -o dalfox.jsonl (exit code 1 means findings)."},
	{"xsstrike", "XSS payload generator, filter analysis and WAF detection. xsstrike -u <URL> --skip --skip-dom --log-file xsstrike.log --file-log-level INFO (--skip is mandatory without a TTY)."},
	{"whatweb", "Web technology fingerprinting. whatweb -i urls.txt --colour=never -q --log-brief=whatweb.txt."},
	{"wafw00f", "WAF detection. wafw00f -i urls.txt -f json -o waf.json."},
	{"gobuster", "Directory, DNS and vhost discovery. gobuster dir -u https://host -w wordlist.txt -q -o gobuster.txt."},
	{"dirb", "Content discovery. dirb https://host/ wordlist.txt -S -r -o dirb.txt; use a wordlist without deletion-like paths (the web-recon pipeline writes one)."},
	{"nmap", "Port scanner with service and script scanning. nmap -sV -sC --script vuln,exploit -oX nmap.xml <target>."},
	{"dnsrecon", "DNS enumeration. dnsrecon -d example.com -j dnsrecon.json (dictionary brute force with -D wordlist)."},
}

func (d *DB) seedBuiltinShellTools() error {
	if v, _, _ := d.GetSetting("lab_shell_tools_v2"); v == "done" {
		return nil
	}
	agents, err := json.Marshal(labShellToolAgents)
	if err != nil {
		return err
	}
	for _, t := range labShellTools {
		exec, err := json.Marshal(map[string]string{"binary": t.key})
		if err != nil {
			return err
		}
		if _, err := d.Exec(`
INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
VALUES ($1, false, $2, '{}'::jsonb, $3, true, 'shell', $4, false)
ON CONFLICT (key) DO UPDATE SET description = EXCLUDED.description`, t.key, t.description, agents, exec); err != nil {
			return fmt.Errorf("shell tool %q: %w", t.key, err)
		}
	}
	return d.SetSetting("lab_shell_tools_v2", "done")
}

var retiredApprovalRules = []string{
	"[Built-in] sqlmap OS shell, file, registry and privilege operations",
	"[Built-in] sqlmap data dumping and arbitrary SQL",
	"[Built-in] nuclei intrusive templates",
	"[Built-in] Brute-force and exploitation tools",
	"[Built-in] nmap exploit and intrusive scripts",
}

func (d *DB) disableRetiredApprovalRules() error {
	if v, _, _ := d.GetSetting("lab_approval_rules_retired_v1"); v == "done" {
		return nil
	}
	for _, name := range retiredApprovalRules {
		if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE name=$1`, name); err != nil {
			return fmt.Errorf("retire rule %q: %w", name, err)
		}
	}
	return d.SetSetting("lab_approval_rules_retired_v1", "done")
}
