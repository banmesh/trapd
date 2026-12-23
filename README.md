# trapd

A tiny multi-protocol credential trap. Go stdlib only, single static binary,
~10–15 MB RSS. Every login attempt and command is written as one JSON line, so
a scanner's strings can never forge another field. Nothing is executed or
stored besides the log.

Protocols: ftp, pop3, imap, redis (default) and, opt-in, postgres, mysql, vnc,
rdp, memcached.

## Build

```bash
go build -trimpath -ldflags="-s -w" -o trapd ./cmd/trapd
```
## Run without Docker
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
| TRAPD_HOSTNAME | localhost | Hostname to use in banners. |
| TRAPD_MAX_CONN | 200	| Maximum number of simultaneous connections. |
| TRAPD_IDLE | 30 | Maximum idle time in seconds. |
| TRAPD_MAX_CMDS | 20| Maximum number of commands per connection. |
| TRAPD_LOG_MAX_BYTES| 	10485760 | Maximum log file size in bytes. |
| TRAPD_HOSTNAME | mail.example.com | shown in banners |
| TRAPD_LOG_MAX_BYTES |10485760	 | rotate when the active file exceeds this; 0 disables rotation |
| TRAPD_LOG_MAX_FILES | 5 | keep trapd.log.1 .. .N; total disk = MAX_BYTES × (N+1)|

Rotation is in-binary: no external logrotate, no SIGHUP. Backups are
renamed trapd.log.1 … trapd.log.N; the oldest is removed. If MAX_FILES=0
the active file is truncated in place — do not use MAX_FILES=0 if CrowdSec
is reading the log, because it can miss lines during truncation.

## Installation

```bash
sudo cscli parsers install local/trapd-logs    # or place the file manually
sudo cscli scenarios install local/trapd-login
sudo cscli scenarios install local/trapd-command
sudo systemctl reload crowdsec
```

```bash
cscli explain --log '{"ts":"2026-12-23T10:00:00Z","event":"login","service":"ftp","src_ip":"1.2.3.4","user":"alice","password":"x"}' --type trapd
```

# Docker Composer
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
      TRAPD_SERVICES: "postgres:5432,mysql:3306,vnc:5900,rdp:3389,memcached:11211"
      TRAPD_LOG: /var/log/trapd/trapd-extra.log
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
## .env (optional)
All values below are defaults; put only the ones you want to change in .env.

```bash
# host port mappings (map low host ports to the container's high ports)
TRAPD_FTP_PORT=21
TRAPD_POP3_PORT=110
TRAPD_IMAP_PORT=143
TRAPD_REDIS_PORT=6379
TRAPD_PG_PORT=5432
TRAPD_MYSQL_PORT=3306
TRAPD_VNC_PORT=5900
TRAPD_RDP_PORT=3389
TRAPD_MEMCACHED_PORT=11211

# tuning
TRAPD_HOSTNAME=mail.example.com
TRAPD_MAX_CONN=200
TRAPD_IDLE=30
TRAPD_MAX_CMDS=20

# log rotation (in-binary)
TRAPD_LOG_MAX_BYTES=10485760
TRAPD_LOG_MAX_FILES=5
```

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
# 3a. Drop everything from the subnet except intra-subnet traffic.
sudo iptables -I DOCKER-USER -s 172.31.60.0/24 -j DROP
sudo iptables -I DOCKER-USER -s 172.31.60.0/24 -d 172.31.60.0/24 -j ACCEPT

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

## Why the iptables rules
enable_ip_masquerade=false only disables source NAT. The container's packets
still leave the bridge with a 172.31.60.x source, and if the host has
ip_forward=1 and a route that accepts that subnet, they are forwarded. The
DOCKER-USER rules are the actual block: DROP for everything from the subnet,
ACCEPT for intra-subnet traffic (trapd ↔ trapd-extra). Published ports are
handled by Docker's nat DOCKER chain before FORWARD, so inbound still
works.

If you change the subnet in compose, update the iptables rules to match.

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
cscli decisions list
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
- Have a stop date. Write down when you'll tear it down; temporary
experiments become permanent liabilities.

### License

MIT — see [LICENSE](LICENSE).
