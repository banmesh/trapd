# trapd

A tiny multi-protocol credential trap. Go stdlib only, single static binary,
~10–15 MB RSS. Every login attempt and command is written as one JSON line, so
a scanner's strings can never forge another field. Nothing is executed or
stored besides the log.

Protocols: ftp, pop3, imap, redis (default) and, opt-in, postgres, mysql, vnc,
rdp, memcached, LDAP/LDAPS, SNMP, SMB, rsync, MSSQL, and raw HTTP/ES/MongoDB.
Optional third-party honeypots (Cowrie, Mailoney) are also available via
compose profiles — see "Optional honeypots" below.

## Quick start with Docker Compose

The compose file lives in `docker-compose.extra.yaml`. It defines four
profiles; none start with a plain `docker compose up -d`:

| Profile | Services | Protocols | Default host ports |
|---|---|---|---|
| `trapd` | trapd | ftp, pop3, imap, redis | 21, 110, 143, 6379 |
| `trapd-extra` | trapd-extra | postgres, mysql, vnc, rdp, memcached, raw HTTP/ES/MongoDB, LDAP/LDAPS, SNMP, SMB, rsync, MSSQL | 5432, 3306, 5900, 3389, 11211, 8080, 9200, 27017, 389, 636, 161/udp, 445, 873, 1433 |
| `cowrie` | cowrie | SSH, Telnet | 2222, 2223 |
| `mailoney` | mailoney | SMTP | 2525 |

Start with just the standard four protocols:

```bash
docker compose -f docker-compose.extra.yaml --profile trapd up -d --build
```
Or all of trapd's protocols:
```bash
docker compose -f docker-compose.extra.yaml \
  --profile trapd --profile trapd-extra up -d --build
```
Or everything, including Cowrie and Mailoney:
```bash
docker compose -f docker-compose.extra.yaml \
  --profile trapd --profile trapd-extra --profile cowrie --profile mailoney up -d --build
```
The --profile "*" wildcard also works:
```bash
docker compose -f docker-compose.extra.yaml --profile "*" up -d.
```
## Host ports and .env
Host ports are configured in .env (same directory as the compose file).
All values below are defaults; put only the ones you want to change in .env.

```dotenv
# trapd host ports (map low host ports to the container's high ports)
TRAPD_FTP_PORT=21
TRAPD_POP3_PORT=110
TRAPD_IMAP_PORT=143
TRAPD_REDIS_PORT=6379
TRAPD_PG_PORT=5432
TRAPD_MYSQL_PORT=3306
TRAPD_VNC_PORT=5900
TRAPD_RDP_PORT=3389
TRAPD_MEMCACHED_PORT=11211
TRAPD_LDAP_PORT=389
TRAPD_LDAPS_PORT=636
TRAPD_SNMP_PORT=161
TRAPD_SMB_PORT=445
TRAPD_RSYNC_PORT=873
TRAPD_MSSQL_PORT=1433
# raw ports ( best fit in extra)
TRAPD_RAW_HTTP_PORT=8080
TRAPD_RAW_ES_PORT=9200
TRAPD_RAW_MONGO_PORT=27017

# tuning
TRAPD_HOSTNAME=mail.example.com
TRAPD_MAX_CONN=200
TRAPD_IDLE=30
TRAPD_MAX_CMDS=20

# log rotation (in-binary)
TRAPD_LOG_MAX_BYTES=10485760
TRAPD_LOG_MAX_FILES=5

# Cowrie / Mailoney (only if you use those profiles)
COWRIE_SSH_PORT=2222
COWRIE_TELNET_PORT=2223
COWRIE_TELNET_ENABLED=no
COWRIE_HOSTNAME=svr04
MAILONEY_PORT=2525
MAILONEY_SERVER_NAME=mail.example.com
```
If the host already runs a real service on a low port (e.g. a real Postgres on
5432), either move the host port (e.g. TRAPD_PG_PORT=15432) or stop the real
service. The trap is only useful on the ports scanners actually hit, so a
dedicated host with nothing else listening is the best setup.

## Protocols
| Service |	Container port	| Default host port	| Notes |
| :--- | :---------------:| :----------------:| :---|
| ftp |	2121	| 21	| banner, USER/PASS, QUIT, SYST, FEAT |
| pop3 |	1110	| 110	| banner, USER/PASS, APOP, CAPA, QUIT |
| imap |	1143	| 143	| banner, LOGIN, AUTHENTICATE PLAIN, CAPABILITY, LOGOUT |
| redis |	6379	| 6379	| RESP arrays and inline; AUTH, QUIT, PING |
| postgres |	5432	| 5432	| StartupMessage; asks for cleartext password |
| mysql |	3306	| 3306	| server greeting, login packet, 1045 error |
| vnc |	5900	| 5900	| RFB 003.008, VNC auth challenge, logs the 16-byte response |
| rdp |	3389	| 3389	| TPKT/X.224 connection request, mstshash cookie |
| memcached |	11211	| 11211	| version, get, quit |
| raw |	8080	| 8080	| HTTP requests (alt-HTTP)|
| raw |	9200	| 9200	| Elasticsearch JSON ({"query":...} or a path like / _cat/indices)|
| raw |	27017	| 27017	| MongoDB wire protocol (OP_MSG / OP_QUERY)|

### LDAP and LDAPS

`ldap:389` accepts unencrypted LDAP. `ldaps:636` uses TLS from the start of
the connection; it is not LDAP StartTLS. Enabling `ldaps` requires a matching
certificate/key pair, supplied through `TRAPD_TLS_CERT` and `TRAPD_TLS_KEY`.
The listener requires TLS 1.2 or newer and rejects plaintext clients.

The Compose files mount `./certs` read-only at `/run/trapd/certs` and expect
`fullchain.pem` and `privkey.pem`. For local testing, create a self-signed
certificate whose hostname/SAN matches the client connection:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout certs/privkey.pem -out certs/fullchain.pem \
  -subj '/CN=trapd.example.test' \
  -addext 'subjectAltName=DNS:trapd.example.test'
```

The private key must be readable by the container's unprivileged uid `65534`;
keep its host permissions restricted. Do not enable the `trapd-extra` profile
without providing both files. For direct binary use, set `TRAPD_TLS_CERT` and
`TRAPD_TLS_KEY` to their paths on disk.

## Build and run without Docker
```bash
go build -trimpath -ldflags="-s -w" -o trapd ./cmd/trapd
```
```bash
TRAPD_SERVICES="ftp:2121,pop3:1110,imap:1143,redis:6379" \
TRAPD_LOG=/tmp/trapd.log \
./trapd
```
## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| TRAPD_SERVICES |	"redis:6379" |Comma-separated list of service:port pairs. See [services.go](./services.go) for the list of supported services. |
| TRAPD_LOG	| /tmp/trapd.log | JSON log file. |
| TRAPD_TLS_CERT | unset | Certificate chain PEM path; required with `ldaps`. |
| TRAPD_TLS_KEY | unset | Private key PEM path; required with `ldaps`. |
| TRAPD_HOSTNAME | localhost | Hostname to use in banners. |
| TRAPD_MAX_CONN | 200	| Maximum number of simultaneous connections. |
| TRAPD_IDLE | 30 | Maximum idle time in seconds. |
| TRAPD_MAX_CMDS | 20| Maximum number of commands per connection. |
| TRAPD_LOG_MAX_BYTES| 	10485760 | Maximum log file size in bytes. |
| TRAPD_HOSTNAME | mail.example.com | shown in banners |
| TRAPD_LOG_MAX_BYTES |10485760	 | rotate when the active file exceeds this; 0 disables rotation |
| TRAPD_LOG_MAX_FILES | 5 | keep trapd.log.1 .. .N; total disk = MAX_BYTES × (N+1)|

## Log rotation
Rotation is in-binary: no external logrotate, no SIGHUP. Backups are
renamed trapd.log.1 … trapd.log.N; the oldest is removed. If MAX_FILES=0
the active file is truncated in place — do not use MAX_FILES=0 if CrowdSec
is reading the log, because it can miss lines during truncation.

## Setup commands
```bash
# 1. Create the log dir with the right ownership BEFORE first `up`.
#    The container runs as uid 65534 (nobody), so the bind mount must be
#    writable by that uid.
mkdir -p trapd-logs
sudo chown 65534:65534 trapd-logs
sudo chmod 0750 trapd-logs

# 2. Build and start the standard profile.
docker compose --profile trapd up -d --build

#    For the extras too:
# docker compose --profile trapd --profile trapd-extra up -d --build

# 3. Block egress on the trap subnet (after `up`, so the network exists).
# 3.a Allow established and related connections
sudo iptables -I DOCKER-USER 1 \
    -s 172.31.60.0/24 \
    -m conntrack --ctstate ESTABLISHED,RELATED \
    -j ACCEPT

# 3.b Allow traffic within the trap subnet
sudo iptables -I DOCKER-USER 2 \
    -s 172.31.60.0/24 \
    -d 172.31.60.0/24 \
    -j ACCEPT

# 3.c Drop all other traffic originating from the trap subnet
sudo iptables -I DOCKER-USER 3 \
    -s 172.31.60.0/24 \
    -j DROP
    
# 4. Persist the rules across reboots.
sudo apt install -y iptables-persistent
sudo netfilter-persistent save

# 5. Verify: the DOCKER-USER chain should show ACCEPT above DROP, then RETURN.
sudo iptables -L DOCKER-USER -n --line-numbers

# 6. Verify egress is blocked. The trapd image is FROM scratch and has no
#    shell, so use a throwaway container on the same network. This is a smoke
#    test: any non-zero exit (timeout, unreachable, refused) means egress is
#    blocked; exit 0 means it is NOT.
docker run --rm --network trapd_trap alpine \
  sh -c 'wget -T3 -O- http://1.1.1.1 >/dev/null 2>&1; echo exit=$?'
# Expected: exit=1 or exit=4 (timeout/unreachable). exit=0 means egress is open.
```

## Check Docker Networks

```bash
docker network ls

for net in $(docker network ls -q); do
    docker network inspect "$net" \
        --format '{{.Name}}: {{range .IPAM.Config}}{{.Subnet}} {{end}}'
done
```

## Why the iptables rules
enable_ip_masquerade=false only disables source NAT. The container's packets
still leave the bridge with a 172.31.60.x source, and if the host has
ip_forward=1 and a route that accepts that subnet, they are forwarded. The
DOCKER-USER rules are the actual block: DROP for everything from the subnet,
ACCEPT for intra-subnet traffic (trapd ↔ trapd-extra). Published ports are
handled by Docker's nat DOCKER chain before FORWARD, so inbound still
works.

If you change the subnet in compose, update the iptables rules to match.

## Optional honeypots (Cowrie, Mailoney)

docker-compose.extra.yaml adds two additional honeypots that are not
part of trapd:

| Profile  | 	Image                     |  	Protocols  | 	Default host ports |
|:---------|:--------------------------|:-----------:|:-------------------|
| cowrie	   | cowrie/cowrie	             | SSH, Telnet	 | 2222, 2223         |
| mailoney	 | ghcr.io/phin3has/mailoney |    	SMTP	     | 2525               |

Both sit on the trap network (172.31.60.0/24), so the DOCKER-USER
egress rules apply to them too — they cannot make outbound connections.
Neither needs outbound: Cowrie's default config is local-only, and Mailoney
is configured with MAILONEY_DB_URL= empty.

## First-time setup
Cowrie's log directory must be writable by Cowrie's uid (999 in the official
image):
```bash
mkdir -p cowrie-logs
sudo chown 999:999 cowrie-logs
sudo chmod 0750 cowrie-logs

# Verify the uid
docker run --rm --entrypoint id cowrie/cowrie:2.5.0
# uid=999(cowrie) gid=999(cowrie) ...
```
If the uid differs from 999, adjust the chown above.

## Start
```bash
# Cowrie only (SSH on host 2222, Telnet disabled by default)
docker compose -f docker-compose.extra.yaml --profile cowrie up -d

# Enable Telnet too
COWRIE_TELNET_ENABLED=yes docker compose -f docker-compose.extra.yaml \
  --profile cowrie up -d

# Mailoney only (SMTP on host 2525)
docker compose -f docker-compose.extra.yaml --profile mailoney up -d

# Everything
docker compose -f docker-compose.extra.yaml \
  --profile trapd --profile trapd-extra --profile cowrie --profile mailoney up -d --build
```
## Logs

| Honeypot	                                                                        | Log location | 	Format |
|:---------|:--------------|--------|
| Cowrie|./cowrie-logs/cowrie.json	| JSON Lines (eventid, src_ip, username, password) |                  |
| Mailoney| Docker json-file (docker compose logs mailoney)	| JSON Lines on stdout (MAILONEY_LOG_JSON=true) |

Cowrie's cowrie.json uses its own schema (eventid: "cowrie.login.failed",
username, password), not trapd's. It needs its own CrowdSec parser; the
official Cowrie collection on the CrowdSec Hub covers it. Mailoney's log
schema depends on the image version — check docker compose logs mailoney
after the first test to see the field names.

## Pin the images

latest is a moving target and an unreviewed update silently changes
behavior. Pin the tags or digests:

```bash
docker image inspect cowrie/cowrie:2.5.0 --format '{{index .RepoDigests 0}}'
docker image inspect ghcr.io/phin3has/mailoney:latest --format '{{index .RepoDigests 0}}'
```
Then update image: in docker-compose.extra.yaml to the digest
(image: cowrie/cowrie@sha256:...).

For Mailoney, verify the publisher before trusting the image:
```bash
docker image inspect ghcr.io/phin3has/mailoney:latest --format '{{index .RepoDigests 0}}'
```
Look for org.opencontainers.image.source pointing to a real repository. The
phin3has image is a community rebuild of the original t3chn0m4g3/mailoney;
both exist and have different maintenance histories.

## Docker Composer (trapd only)
```yaml
services:
  trapd:
    profiles: ["trapd"]
    build: .
    restart: unless-stopped
    environment:
      TRAPD_SERVICES: "ftp:2121,pop3:1110,imap:1143,redis:6379"
      TRAPD_LOG: /var/log/trapd/trapd.log
      TRAPD_HOSTNAME: ${TRAPD_HOSTNAME:-mail.example.com}
      TRAPD_MAX_CONN: ${TRAPD_MAX_CONN:-200}
      TRAPD_IDLE: ${TRAPD_IDLE:-30}
      TRAPD_MAX_CMDS: ${TRAPD_MAX_CMDS:-20}
      TRAPD_LOG_MAX_BYTES: ${TRAPD_LOG_MAX_BYTES:-10485760}
      TRAPD_LOG_MAX_FILES: ${TRAPD_LOG_MAX_FILES:-5}
    ports:
      - "${TRAPD_FTP_PORT:-21}:2121"
      - "${TRAPD_POP3_PORT:-110}:1110"
      - "${TRAPD_IMAP_PORT:-143}:1143"
      - "${TRAPD_REDIS_PORT:-6379}:6379"
    volumes:
      - ./trapd-logs:/var/log/trapd
    networks:
      - trap
    deploy:
      resources:
        limits:
          memory: 64M
          cpus: "0.5"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  trapd-extra:
    profiles: ["trapd-extra"]
    build: .
    restart: unless-stopped
    environment:
      TRAPD_SERVICES: "postgres:5432,mysql:3306,vnc:5900,rdp:3389,memcached:11211,ldap:389,ldaps:636,snmp:161,smb:445,rsync:873,mssql:1433"
      TRAPD_LOG: /var/log/trapd/trapd-extra.log
      TRAPD_TLS_CERT: /run/trapd/certs/fullchain.pem
      TRAPD_TLS_KEY: /run/trapd/certs/privkey.pem
      TRAPD_HOSTNAME: ${TRAPD_HOSTNAME:-mail.example.com}
      TRAPD_MAX_CONN: ${TRAPD_MAX_CONN:-200}
      TRAPD_IDLE: ${TRAPD_IDLE:-30}
      TRAPD_MAX_CMDS: ${TRAPD_MAX_CMDS:-20}
      TRAPD_LOG_MAX_BYTES: ${TRAPD_LOG_MAX_BYTES:-10485760}
      TRAPD_LOG_MAX_FILES: ${TRAPD_LOG_MAX_FILES:-5}
    ports:
      - "${TRAPD_PG_PORT:-5432}:5432"
      - "${TRAPD_MYSQL_PORT:-3306}:3306"
      - "${TRAPD_VNC_PORT:-5900}:5900"
      - "${TRAPD_RDP_PORT:-3389}:3389"
      - "${TRAPD_MEMCACHED_PORT:-11211}:11211"
      - "${TRAPD_LDAP_PORT:-389}:389"
      - "${TRAPD_LDAPS_PORT:-636}:636"
      - "${TRAPD_SNMP_PORT:-161}:161/udp"
      - "${TRAPD_SMB_PORT:-445}:445"
      - "${TRAPD_RSYNC_PORT:-873}:873"
      - "${TRAPD_MSSQL_PORT:-1433}:1433"
    volumes:
      - ./trapd-logs:/var/log/trapd
      - ./certs:/run/trapd/certs:ro
    networks:
      - trap
    deploy:
      resources:
        limits:
          memory: 64M
          cpus: "0.5"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

networks:
  trap:
    driver: bridge
    # NOTE: enable_ip_masquerade=false only disables NAT for outbound traffic.
    # It does NOT block outbound connect(). Use host iptables rules on the
    # bridge subnet to actually prevent egress — see "Setup commands" below.
    driver_opts:
      com.docker.network.bridge.enable_ip_masquerade: "false"
    ipam:
      config:
        - subnet: 172.31.60.0/24
```
## Docker Image
The Docker image for trapd is available on Docker Hub at mp0185/trapd.
```bash
docker pull mp0185/trapd
```

## CrowdSec integration

 ### 1. Make the log readable by CrowdSec
The log file is 0640 owned by 65534:65534. CrowdSec usually runs as its own
user. Either add that user to group 65534, or change the directory group:

```bash
# Option A: give the trapd-logs directory to crowdsec as group owner
sudo chown 65534:crowdsec trapd-logs
sudo chmod 0750 trapd-logs

# Option B: add the crowdsec user to group 65534
sudo usermod -aG 65534 crowdsec
```
Option A is cleaner. The file stays owner-only readable by the writer and
group-readable by CrowdSec.

### 2. Acquisition
/etc/crowdsec/acquis.d/trapd.yaml:
```yaml
filenames:
  - /var/log/trapd/trapd.log
  - /var/log/trapd/trapd-extra.log
labels:
  type: trapd
```
Both files share the type: trapd label; the service field inside each event
tells you which protocol it was. If you only run one profile, remove the other
filename (CrowdSec warns about missing files on every poll).

### 3. Parser
~/.crowdsec/parsers/s01-parse/local/trapd-logs.yaml:
```yaml
name: local/trapd-logs
description: "Parse trapd honeypot JSON logs"
filter: "evt.Line.Labels.type == 'trapd'"
onsuccess: next_stage

nodes:
  - filter: "JsonExtract(evt.Line.Raw, 'event') != nil"
    statics:
      - target: evt.StrTime
        expression: "JsonExtract(evt.Line.Raw, 'ts')"
      - meta: source_ip
        expression: "JsonExtract(evt.Line.Raw, 'src_ip')"
      - meta: service
        expression: "JsonExtract(evt.Line.Raw, 'service')"
      - meta: trapd_port
        expression: "JsonExtract(evt.Line.Raw, 'port')"
      - meta: log_type
        expression: "sprintf('trapd_%s', JsonExtract(evt.Line.Raw, 'event'))"

  - filter: "JsonExtract(evt.Line.Raw, 'event') == 'login'"
    statics:
      - meta: target_user
        expression: "JsonExtract(evt.Line.Raw, 'user')"
      - meta: trapd_password
        expression: "JsonExtract(evt.Line.Raw, 'password')"
      - meta: trapd_database
        expression: "JsonExtract(evt.Line.Raw, 'database')"
      - meta: trapd_hash
        expression: "JsonExtract(evt.Line.Raw, 'hash')"

  - filter: "JsonExtract(evt.Line.Raw, 'event') == 'command'"
    statics:
      - meta: trapd_command
        expression: "JsonExtract(evt.Line.Raw, 'command')"

  - filter: "JsonExtract(evt.Line.Raw, 'event') == 'raw'"
    statics:
      - meta: trapd_raw_bytes
        expression: "JsonExtract(evt.Line.Raw, 'bytes')"
      - meta: trapd_raw_printable
        expression: "JsonExtract(evt.Line.Raw, 'printable')"
```
Every field in a trapd event is a JSON string or number (the Go log.Field and
proto.clip functions latin-1-decode bytes, so user/password/command are
always strings). No b64 objects to unwrap.

### 4. Scenarios
~/.crowdsec/scenarios/local/trapd-login.yaml:
```yaml
type: leaky
name: local/trapd-login
description: "trapd: multiple login attempts from one source"
filter: "evt.Meta.log_type == 'trapd_login'"
groupby: "evt.Meta.source_ip"
capacity: 3
leakspeed: "10s"
blackhole: 1m
labels:
  service: trapd
  type: bruteforce
  remediation: true
```
~/.crowdsec/scenarios/local/trapd-command.yaml:
```yaml
type: leaky
name: local/trapd-command
description: "trapd: command sent to honeypot"
filter: "evt.Meta.log_type == 'trapd_command'"
groupby: "evt.Meta.source_ip"
capacity: 1
leakspeed: "1m"
blackhole: 5m
labels:
  service: trapd
  type: command
  remediation: true
```
Optional connection-flood scenario (trapd-connect.yaml):
```yaml
type: leaky
name: local/trapd-connect-flood
description: "trapd: connection flood"
filter: "evt.Meta.log_type == 'trapd_connect'"
groupby: "evt.Meta.source_ip"
capacity: 20
leakspeed: "1s"
blackhole: 10m
labels:
  service: trapd
  type: scan
  remediation: true
```

LDAP (trapd-ldap.yaml)
LDAP Bind failures are credential attempts. The existing local/trapd-login scenario already fires on any login event, but LDAP deserves its own scenario because the bind DN is often a full distinguished name (e.g. cn=admin,dc=example,dc=com), and you may want a different threshold:

```yaml
type: leaky
name: local/trapd-ldap-login
description: "trapd: LDAP bind attempt from one source"
filter: "evt.Meta.log_type == 'trapd_login' && evt.Meta.service in ['ldap', 'ldaps']"
groupby: "evt.Meta.source_ip"
capacity: 3
leakspeed: "10s"
blackhole: 10m
labels:
  service: ldap
  type: bruteforce
  remediation: true
```
Three LDAP binds from the same IP in 10 seconds → ban 10 minutes. This is the same threshold as the generic trapd-login scenario, but scoped to LDAP so you can tune it independently.

SMB (trapd-smb.yaml)
The SMB handler captures user, domain, workstation, and hashcat. A single SMB login attempt is suspicious — no legitimate client should authenticate to a trap. Use type: trigger for immediate banning:

```yaml
type: trigger
name: local/trapd-smb-login
description: "trapd: SMB authentication attempt from one source"
filter: "evt.Meta.log_type == 'trapd_login' && evt.Meta.service == 'smb'"
groupby: "evt.Meta.source_ip"
blackhole: 1h
labels:
  service: smb
  type: bruteforce
  remediation: true
```
A single SMB login event → ban 1 hour. The hashcat field is preserved in evt.Parsed.smb_hashcat for later analysis (not used in the filter). This mirrors the CrowdSec Hub's crowdsecurity/smb-bf scenario, which uses leakspeed: 10s, capacity: 5, blackhole: 5m for real Samba logs . For a trap, trigger with a longer blackhole is more appropriate because every SMB auth attempt is a probe.

SNMP (trapd-snmp.yaml)

SNMP events are not login attempts; unsolicited SNMP traffic and OID enumeration are reconnaissance. A single SNMP packet from an unknown source is worth banning:
```yaml
type: trigger
name: local/trapd-snmp-probe
description: "trapd: SNMP probe from one source"
filter: "evt.Meta.log_type == 'trapd_snmp'"
groupby: "evt.Meta.source_ip"
blackhole: 10m
labels:
  service: snmp
  type: scan
  remediation: true
```
Any SNMP packet → ban 10 minutes. This is aggressive but appropriate for a trap: no legitimate SNMP manager should be sending requests to a honeypot. trapd intentionally does not log SNMP community strings because SNMPv1/v2c communities are shared secrets.

Legacy-only: SNMP default-community scenario (trapd-snmp-default-community.yaml)

This only matches older log records that already contained a `community` field. Current trapd events omit the secret, so this scenario will not match new traffic.

```yaml
type: trigger
name: local/trapd-snmp-default-community
description: "trapd: SNMP probe with default community string"
filter: >
  evt.Meta.log_type == 'trapd_snmp' &&
  evt.Meta.trapd_community in ['public', 'private']
groupby: "evt.Meta.source_ip"
blackhole: 1h
labels:
  service: snmp
  type: scan
  remediation: true
```
For matching legacy records, this bans for 1 hour instead of 10 minutes when the scanner used a default community string. The parser retains that field only for compatibility with existing logs.

The existing local/trapd-login scenario (capacity: 3, leakspeed: 10s, blackhole: 1m) will also fire on LDAP and SMB login events, because the base parser sets Meta.log_type = trapd_login for every login event regardless of service. The service-specific scenarios above are additive — they don't replace the generic one. If you want the generic scenario to stop firing on LDAP/SMB, add a filter exclusion:

```yaml
filter: "evt.Meta.log_type == 'trapd_login' && evt.Meta.service != 'ldap' && evt.Meta.service != 'smb'"
```
Whether to do this depends on whether you want the generic 3-in-10s rule to apply to LDAP/SMB, or whether the service-specific rules (trigger for SMB, 3-in-10s for LDAP) are sufficient. The service-specific rules are stricter for SMB (1 event vs 3) and the same for LDAP (3 events). Keeping both means SMB gets banned on the first event by local/trapd-smb-login and also potentially by local/trapd-login after 3 events — which is redundant but harmless (the first ban fires).

### 5. Install and reload
```bash
sudo cscli parsers install local/trapd-logs
sudo cscli scenarios install local/trapd-login
sudo cscli scenarios install local/trapd-command
sudo systemctl reload crowdsec
```
### 6. Test
```bash
# Parser only — should show Meta.source_ip = 1.2.3.4
cscli explain --log \
  '{"ts":"2026-12-23T10:00:00Z","event":"login","service":"ftp","port":2121,"src_ip":"1.2.3.4","src_port":54321,"user":"alice","password":"x"}' \
  --type trapd

# Scenario — three login events from the same IP should trigger a ban
for i in 1 2 3; do
  cscli explain --log \
    "{\"ts\":\"2026-12-23T10:00:0${i}Z\",\"event\":\"login\",\"service\":\"ftp\",\"port\":2121,\"src_ip\":\"1.2.3.4\",\"src_port\":5432${i},\"user\":\"u${i}\",\"password\":\"p${i}\"}" \
    --type trapd
done

# RAW

# Parser
cscli explain --log \
  '{"event":"raw","bytes":"474554202f20485454502f312e310d0a","port":8080,"printable":"GET / HTTP/1.1..","service":"raw","src_ip":"1.2.3.4","src_port":54321,"ts":"2026-12-23T10:00:00Z"}' \
  --type trapd

# Scenario: 3 raw events from the same IP
for i in 1 2 3; do
  cscli explain --log \
    "{\"event\":\"raw\",\"bytes\":\"474554202f\",\"port\":8080,\"printable\":\"GET / \",\"service\":\"raw\",\"src_ip\":\"1.2.3.4\",\"src_port\":5432${i},\"ts\":\"2026-12-23T10:00:0${i}Z\"}" \
    --type trapd
done

# LDAP
cscli explain --log \
  '{"event":"login","service":"ldap","src_ip":"1.2.3.4","user":"cn=admin,dc=example,dc=com","password":"hunter2","ts":"2026-12-25T15:00:00Z"}' \
  --type trapd

# SMB
cscli explain --log \
  '{"event":"login","service":"smb","src_ip":"1.2.3.4","user":"WORKGROUP\\alice","domain":"WORKGROUP","workstation":"DESKTOP-ABC","hash":"aabbcc","detail":"ntlmv2","hashcat":"alice::WORKGROUP:...","ts":"2026-12-25T15:00:00Z"}' \
  --type trapd

# SNMP
cscli explain --log \
  '{"event":"snmp","service":"snmp","src_ip":"1.2.3.4","version":"2c","oids":["1.3.6.1.2.1.1.1.0"],"ts":"2026-12-25T15:00:00Z"}' \
  --type trapd

cscli decisions list
```
Whitelist note: CrowdSec's default whitelist includes 192.168.0.0/16,
10.0.0.0/8, 172.16.0.0/12, and 127.0.0.0/8. Testing from a LAN IP will
parse, fire the scenario, and then be suppressed by the whitelist — you'll
see the alert in cscli alerts list but no decision in cscli decisions list. Test from a non-RFC1918 IP, or temporarily remove the whitelist entry
for your test subnet.

## Tests

- Pure-stdlib Python test scripts under tests/:
- tests/test_all.py — trapd protocols (ftp, pop3, imap, redis, memcached, postgres, mysql, vnc, rdp)
- tests/test_ldap.py and tests/test_ldaps.py — LDAP bind response; LDAPS requires the `trapd-extra` profile and TLS certificate files
- tests/extra/test_all_extra.py — Cowrie/Mailoney protocols (ssh, telnet, smtp)

### Run against a host:
```bash
python3 tests/test_all.py 192.168.0.184
python3 tests/test_ldap.py 192.168.0.184
python3 tests/test_ldaps.py 192.168.0.184
python3 tests/extra/test_all_extra.py 192.168.0.184

# test_raw.py defaults to 8080. To test 9200 or 27017, pass -p:
python3 tests/test_raw.py 192.168.30.184 -p 9200
python3 tests/test_raw.py 192.168.30.184 -p 27017
```
Host resolution order: --host / -H, TRAPD_HOST env var, first
positional argument, 127.0.0.1. Port resolution: --port / -p,
TRAPD_<SERVICE>_PORT env var (e.g. TRAPD_FTP_PORT), the service's default
container port.

The test scripts verify the wire protocol only. To confirm the trap also
logged the attempt, run tail and jq against the log file after a test:

```bash
tail -5 /opt/docker/containers/trapd/trapd-logs/trapd.log | jq .
tail -5 /opt/docker/containers/trapd/trapd-logs/trapd-extra.log | jq .
```

## Security notes
- No execution, no storage. The binary only reads bytes from sockets and
writes JSON lines to one file. There is no shell, no filesystem write beyond
the log, no outbound network connection from the binary itself.
- Low-interaction. It simulates banners and failed logins; it does not
implement any protocol deeply enough to be a real service.
- Egress block is the iptables rule, not the compose setting. See above.
- Don't run it on a flat home network. A honeypot is designed to be touched
by attackers. Put it on an isolated segment or a dedicated VPS with no route
to anything you care about.
- No counter-hacking. Do not scan back, do not attempt to log in to the
source IP. CrowdSec bans are enough.
experiments become permanent liabilities.
- Cowrie and Mailoney are full implementations (Python/Go), not low-interaction traps.
  They simulate more of the protocol, which means a larger attack surface. Keep them
  on the `trap` network with egress blocked, and pin their image tags.
- Cowrie's default config accepts any password and drops into a fake shell. That's
  intentional (it captures the session), but it means an attacker gets a shell — make
  sure it's the fake one, not a real one, and that no real files are accessible.
- Mailoney has had bugs in AUTH PLAIN parsing that expose credentials in logs differently
  than expected. Check the log output after the first test to confirm the fields look
  right.
- Have a stop date. Write down when you'll tear it down; temporary

## License

MIT — see [LICENSE](LICENSE).

One file, `internal/proto/smb.go`, is a derivative work of the Honeypot64 SMB
trap in [ipv64net/node64](https://github.com/ipv64net/node64), which is
licensed under the **Apache License 2.0**. That file carries its own Apache-2.0
header and is distributed under the Apache-2.0 terms. The Apache-2.0 license
text is in [LICENSE-APACHE](LICENSE-APACHE).

Everything else in this repository is MIT.
