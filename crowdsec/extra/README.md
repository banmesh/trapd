# Cowrie and Mailoney — CrowdSec integration

CrowdSec setup for the two optional honeypots in `docker-compose.extra.yaml`:

| Profile    | Service             | Protocols   | Log source                               |
|------------|---------------------|-------------|------------------------------------------|
| `cowrie`   | `honeypot-cowrie`   | SSH, Telnet | `./cowrie-logs/cowrie.json` (JSON Lines) |
| `mailoney` | `honeypot-mailoney` | SMTP        | Docker stdout (`MAILONEY_LOG_JSON=true`) |

Both parsers, both acquisitions, and the four scenarios are local (not from the
CrowdSec Hub). They live under `/etc/crowdsec/`:

```bash
/etc/crowdsec/
├── acquis.d/
│ ├── cowrie.yaml # file source, ./cowrie-logs/cowrie.json
│ └── mailoney.yaml # docker source, container_name: honeypot-mailoney
├── parsers/s01-parse/
│ ├── cowrie-logs.yaml # sets Meta.log_type=cowrie, Meta.cowrie_eventid, Meta.source_ip
│ └── mailoney-logs.yaml # sets Meta.log_type=mailoney, Meta.mailoney_event, Meta.source_ip
└── scenarios/
├── cowrie-bruteforce.yaml # 4 failed logins in 1 min -> ban 5m
├── cowrie-login-success.yaml # 1 successful login -> ban 1h
├── cowrie-intruder.yaml # 1 command/upload/download/tcpip -> ban 1h
├── mailoney-hit.yaml # 5 connections in 1 min -> ban 5m
└── mailoney-abuse.yaml # session ended with credentials/mail -> ban 5m
```

## Prerequisites

### Cowrie

- `cowrie` profile started: `docker compose -f docker-compose.extra.yaml --profile cowrie up -d`
- `./cowrie-logs/cowrie.json` exists and is readable by the CrowdSec user
- CrowdSec can see `/var/log/cowrie/cowrie.json` — either:
    - **CrowdSec on host**: the acquisition path is the host path (`./cowrie-logs/cowrie.json`), or
    - **CrowdSec in container**: mount `./cowrie-logs:/var/log/cowrie:ro` into the CrowdSec container

### Mailoney

- `mailoney` profile started: `docker compose -f docker-compose.extra.yaml --profile mailoney up -d`
- CrowdSec can read the container's stdout — either:
    - **CrowdSec on host**: it already has `/var/run/docker.sock` access (default for a host install), or
    - **CrowdSec in container**: `/var/run/docker.sock` must be mounted into the CrowdSec container
- Verify: `docker exec crowdsec ls -la /var/run/docker.sock` (if CrowdSec is containerized)

### Whitelist

CrowdSec's default whitelist includes RFC1918 ranges (`192.168.0.0/16`,
`10.0.0.0/8`, `172.16.0.0/12`) and `127.0.0.0/8`. If you test from a LAN IP,
the parser and scenario will fire, but the decision is suppressed. Check
`cscli alerts list` to confirm the scenario fired, and `cscli decisions list`
to confirm the ban. To test banning from a LAN IP, temporarily remove the
whitelist entry for your test subnet from
`/etc/crowdsec/parsers/s02-enrich/whitelists.yaml` and reload CrowdSec.

## Install

Copy the parser, scenario, and acquisition files into `/etc/crowdsec/`:

```bash
sudo cp cowrie-logs.yaml    /etc/crowdsec/parsers/s01-parse/
sudo cp mailoney-logs.yaml  /etc/crowdsec/parsers/s01-parse/

sudo cp cowrie-bruteforce.yaml     /etc/crowdsec/scenarios/
sudo cp cowrie-login-success.yaml  /etc/crowdsec/scenarios/
sudo cp cowrie-intruder.yaml       /etc/crowdsec/scenarios/
sudo cp mailoney-hit.yaml          /etc/crowdsec/scenarios/
sudo cp mailoney-abuse.yaml        /etc/crowdsec/scenarios/

sudo cp cowrie.yaml   /etc/crowdsec/acquis.d/
sudo cp mailoney.yaml /etc/crowdsec/acquis.d/
```

If you prefer the cscli path for parsers and scenarios (they end up in the same place, just with a local/ prefix):

 ```bash
sudo cscli parsers install local/cowrie-logs
sudo cscli parsers install local/mailoney-logs
sudo cscli scenarios install local/cowrie-bruteforce
sudo cscli scenarios install local/cowrie-login-success
sudo cscli scenarios install local/cowrie-intruder
sudo cscli scenarios install local/mailoney-hit
sudo cscli scenarios install local/mailoney-abuse
```

Then reload:

```bash
sudo systemctl reload crowdsec
```

cscli parsers install and cscli scenarios install expect the file to exist
under ~/.crowdsec/parsers/s01-parse/local/ or ~/.crowdsec/scenarios/local/
first — copy it there before running the command, or just use sudo cp to
/etc/crowdsec/ directly.

## Verify after installing parsers

```bash
sudo cscli parsers install local/cowrie-logs
sudo cscli parsers install local/mailoney-logs
sudo systemctl reload crowdsec
```

## Verify parsers are loaded

```bash
sudo cscli parsers list | grep -E 'cowrie|mailoney'
sudo cscli scenarios list | grep -E 'cowrie|mailoney'
sudo cscli acquisition list | grep -E 'cowrie|mailoney'
```

Expected: each shows the local parser/scenario/acquisition with status enabled.
If a parser shows disabled or is missing, check the file for YAML syntax
errors and the CrowdSec log:

```bash
sudo tail -50 /var/log/crowdsec/crowdsec.log
```

The most common load failure is statics: at the top level instead of inside
nodes: — the parser file won't load at all. The second most common is the
parsed: key, which doesn't exist in CrowdSec's statics schema (use
target: evt.Parsed.<name> instead).

## Test each parser with representative lines:

```bash
# Cowrie — login failed
cscli explain --log \
  '{"eventid":"cowrie.login.failed","src_ip":"1.2.3.4","username":"root","password":"x","session":"abc","timestamp":"2026-12-23T10:00:00.000000Z"}' \
  --type cowrie

# Cowrie — command input
cscli explain --log \
  '{"eventid":"cowrie.command.input","src_ip":"1.2.3.4","input":"whoami","session":"abc","timestamp":"2026-12-23T10:00:01.000000Z"}' \
  --type cowrie

# Mailoney — session started (no credentials yet)
cscli explain --log \
  '{"event":"session_started","src_ip":"1.2.3.4"}' \
  --type mailoney

# Mailoney — session ended with credentials
cscli explain --log \
  '{"event":"session_ended","src_ip":"1.2.3.4","credentials":[["user1","pass1"]]}' \
  --type mailoney

# Mailoney — session ended with no captures
cscli explain --log \
  '{"event":"session_ended","src_ip":"1.2.3.4"}' \
  --type mailoney
```

## Expected output

For each line, cscli explain shows the parsers that ran and the fields they
set. The important ones:

### Cowrie — login failed:

- Meta.log_type = cowrie
- Meta.service = cowrie
- Meta.source_ip = 1.2.3.4
- Meta.cowrie_eventid = cowrie.login.failed
- Parsed.cowrie_username = root
- Parsed.cowrie_password = x
- Meta.target_user is not set (the parser uses Parsed.cowrie_username, not Meta.target_user)
- evt.StrTime = 2026-12-23T10:00:00.000000Z

### Cowrie — command input:

- Meta.log_type = cowrie
- Meta.source_ip = 1.2.3.4
- Meta.cowrie_eventid = cowrie.command.input
- Parsed.cowrie_input = whoami

### Cowrie — session connect:

- Meta.log_type = cowrie
- Meta.source_ip = 1.2.3.4
- Meta.cowrie_eventid = cowrie.session.connect
- Parsed.cowrie_session = abc
- Parsed.cowrie_username, cowrie_password, cowrie_input are all empty (the keys are absent in the JSON)

### Mailoney — session started:

- Meta.log_type = mailoney
- Meta.service = smtp
- Meta.source_ip = 1.2.3.4
- Meta.mailoney_event = session_started
- Parsed.mailoney_has_credentials = false (the credentials key is absent)
- Parsed.mailoney_has_mail = false

### Mailoney — session ended with credentials:

- Meta.log_type = mailoney
- Meta.source_ip = 1.2.3.4
- Meta.mailoney_event = session_ended
- Parsed.mailoney_has_credentials = true (the credentials key is present and non-empty)
  = Parsed.mailoney_has_mail = false

### Mailoney — session ended with no captures:

- Meta.mailoney_event = session_ended
- Parsed.mailoney_has_credentials = false
- Parsed.mailoney_has_mail = false

## Verify scenarios fire

cscli explain with --type runs the parser and then the enrichment and
scenario stages, so the same commands above also show which scenarios matched.
If a scenario fired, the output includes a line like:

```text
├ s01-parse/local/mailoney-logs: OK
├ s02-enrich/...: OK
├ local/mailoney-abuse: triggered
```

To see the full pipeline including whitelist and decision:

```bash
cscli explain --log \
  '{"event":"session_ended","src_ip":"1.2.3.4","credentials":[["user1","pass1"]]}' \
  --type mailoney --verbose
```
Look for whitelisted in the output — if 192.168.0.0/16 is in the default
whitelist and src_ip is 1.2.3.4, the scenario triggers but the decision is
suppressed.

To test without the whitelist interfering:
```bash
# Temporarily comment out the RFC1918 whitelist
sudo cp /etc/crowdsec/parsers/s02-enrich/whitelists.yaml \
        /etc/crowdsec/parsers/s02-enrich/whitelists.yaml.bak
sudo sed -i 's/^\(\s*-\s*192\.168\.0\.0\/16\)/# \1/' \
        /etc/crowdsec/parsers/s02-enrich/whitelists.yaml
sudo systemctl reload crowdsec

# Re-run the explain
cscli explain --log '...' --type mailoney

# Restore when done
sudo cp /etc/crowdsec/parsers/s02-enrich/whitelists.yaml.bak \
        /etc/crowdsec/parsers/s02-enrich/whitelists.yaml
sudo systemctl reload crowdsec
```

## Verify end-to-end with the running honeypot

Parser-only tests use cscli explain, which doesn't need the honeypot. To
verify the full path (honeypot → log → acquisition → parser → scenario →
decision), send real traffic:

## Cowrie (SSH)
```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -p 2222 testuser@192.168.30.184
# Enter any password, 4 times (4 separate ssh invocations)
```

After 4 failed logins, on the trap host:
```bash
sudo cscli alerts list | head
sudo cscli decisions list | head
```

## Cowrie (successful login → command)

Cowrie's default config accepts any password and drops into a fake shell. One
successful login should trigger local/cowrie-login-success:

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -p 2222 testuser@192.168.30.184
# Enter any password, then run `whoami` in the shell
```

The local/cowrie-login-success scenario fires on the login and
local/cowrie-intruder fires on the whoami command.

## Mailoney (SMTP)

```bash
# Send EHLO + AUTH PLAIN with bogus credentials
python3 - <<'EOF'
import base64, socket
s = socket.create_connection(("192.168.30.184", 2525), timeout=3)
s.recv(1024)                                      # banner
s.sendall(b"EHLO test\r\n");  s.recv(1024)
s.sendall(b"AUTH PLAIN " +
          base64.b64encode(b"\x00user\x00pass") + b"\r\n")
s.recv(1024)
s.sendall(b"QUIT\r\n")
s.close()
EOF
```
After the session ends, cscli alerts list should show
local/mailoney-abuse with service: smtp.
 
## Troubleshooting

| Symptom                                                         | 	Cause                                                                                         | Fix                                                                                           |
|:----------------------------------------------------------------|:----------------------------------------------------------------------------------------------|:----------------------------------------------------------------------------------------------|
| cscli parsers install local/cowrie-logs errors "file not found" | 	File not copied to ~/.crowdsec/parsers/s01-parse/local/	                                       | sudo cp to /etc/crowdsec/parsers/s01-parse/ directly, or copy to ~/.crowdsec/.../local/ first |
| cscli parsers list doesn't show the parser	                      | YAML syntax error, or statics: at top level	                                                   | Check sudo tail /var/log/crowdsec/crowdsec.log; move statics: inside nodes:                   |
| Parser loads but cscli explain doesn't match                    | 	type label not set by acquisition                                                             | 	cscli acquisition list shows labels: type: cowrie; check acquis.d/cowrie.yaml                 |
| Parsed.mailoney_has_credentials is true when key is absent      | 	JsonExtract(...) != '' doesn't handle nil	                                                     | Use JsonExtract(...) in [nil, ''] ? 'false' : 'true'                                          |
| Cowrie events not appearing	                                     | ./cowrie-logs/cowrie.json not readable by CrowdSec, or acquisition path wrong	                 | ls -la ./cowrie-logs/; ensure CrowdSec user can read; check acquisition filenames: path       |
| Mailoney events not appearing	                                   | docker.sock not mounted in CrowdSec container, or follow_stderr: true picking up banner lines	 | Verify docker exec crowdsec ls /var/run/docker.sock; keep follow_stderr: false                |
| Scenario fires but no decision	                                  | RFC1918 whitelist	                                                                             | See "Whitelist" above                                                                         |
| cscli explain shows nil in Meta.source_ip                       | 	src_ip missing from the log line	                                                              | Check the honeypot's log format; the parser filter should exclude lines without src_ip        |

## Files in this directory

| File	                                            | Purpose |
|:------------------------------------------------|:--------|
| cowrie-logs.yaml|Parser for Cowrie's cowrie.json |         
|mailoney-logs.yaml|Parser for Mailoney's stdout JSON |         
|cowrie.yaml	|Acquisition for Cowrie's file log |
|mailoney.yaml	|Acquisition for Mailoney's docker stdout |
|cowrie-bruteforce.yaml	|Scenario: 4 failed logins in 1 min → ban 5m |
|cowrie-login-success.yaml	|Scenario: 1 successful login → ban 1h |
|cowrie-intruder.yaml	|Scenario: 1 command/upload/download/tcpip → ban 1h |
|mailoney-hit.yaml	|Scenario: 5 connections in 1 min → ban 5m |
|mailoney-abuse.yaml	|Scenario: session ended with credentials/mail → ban 5m |
