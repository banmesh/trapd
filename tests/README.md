# trapd

# trapd protocol tests

Pure-stdlib Python test scripts. No installs needed.

## Usage

Run all tests against one host:

```python
# trapd only
python3 tests/test_all.py 192.168.0.184

# Cowrie/Mailoney only
python3 tests/extra/test_all_extra.py 192.168.0.184

# One extra protocol
python3 tests/extra/test_ssh.py 192.168.0.184
python3 tests/extra/test_telnet.py 192.168.0.184
python3 tests/extra/test_smtp.py 192.168.0.184
```
Run one test:
```python
python3 tests/test_ftp.py 192.168.0.184
python3 tests/test_ldap.py 192.168.0.184
python3 tests/test_ldaps.py 192.168.0.184  # trapd-extra must be running with TLS cert/key
```

Use env vars for the host and per-service ports (matches the compose .env):
```bash
export TRAPD_HOST=192.168.30.184
export TRAPD_FTP_PORT=21
export TRAPD_POP3_PORT=110
export TRAPD_IMAP_PORT=143
export TRAPD_REDIS_PORT=6379
export TRAPD_PG_PORT=5432
export TRAPD_MYSQL_PORT=3306
export TRAPD_VNC_PORT=5900
export TRAPD_RDP_PORT=3389
export TRAPD_MEMCACHED_PORT=11211

python3 tests/test_all.py
```
Extra tests for Cowrie/Mailoney only:
```bash
export TRAPD_HOST=192.168.30.184
export TRAPD_SSH_PORT=22
export TRAPD_TELNET_PORT=23
export TRAPD_SMTP_PORT=25

python3 tests/extra/test_all_extra.py
```

The TRAPD_<SERVICE>_PORT env vars are the host-side ports, not the
container-side defaults. If you didn't change the compose .env, the host
ports match the container defaults and the defaults in trapd_common.py
work without any env vars.

### Host resolution order

The host resolution order is as follows:

1. Environment variables (TRAPD_HOST, TRAPD_<SERVICE>_PORT)
2. Command-line arguments
3. Defaults in trapd_common.py

### Exit codes
Each script exits 0 if all its checks passed, 1 otherwise. test_all.py
exits 1 if any service failed.

### What each test asserts

| Service	| Checks |
| :--- | :--- |
| ftp	| banner 220 , USER → 331 , PASS → 530 , QUIT → 221 |
| pop3	| banner +OK , USER → +OK, PASS → -ERR , QUIT → +OK |
| imap	| banner * OK , LOGIN → <tag> NO , LOGOUT → BYE |
| redis	| inline AUTH → -WRONGPASS, PING → -NOAUTH, QUIT → +OK, RESP-array AUTH → -WRONGPASS |
| memcached	| version → VERSION , get foo → ERROR, quit closes |
| postgres	| R auth request (length 8, code 3), p password, E error mentioning "password authentication failed" |
| mysql	| server greeting (protocol 0x0a, version string), then 0xff error with code 1045 and "Access denied" |
| vnc	| banner RFB 003.008\n, security type 02, 16-byte challenge, SecurityResult status 1, reason "Authentication failure" |
| rdp	| 19-byte reply matching 030000130ed000001234000300080005000000 |
| raw	| banner "HTTP/1.1 200 OK" |
| ldap	| BindRequest returns InvalidCredentials (49) |
| ldaps	| TLS handshake succeeds; BindRequest returns InvalidCredentials (49) |
| snmp	| UDP trap receiver; GetRequest test packets are ignored and receive no response |
| smb	| banner "Server service" <br/>|
| rsync	| Username, module, and an MD5 challenge response (hashcat -m 10)|
| mssql	| Plaintext username and password, database, client hostname, app name|
| socks	| SOCKS5 no-auth, SOCKS5 user/pass, SOCKS4, SOCKS4a|

### Verifying the log side

The scripts only check the wire protocol. To confirm the trap also logged
the attempt, after running a test:

```bash
tail -5 /opt/docker/containers/trapd/trapd-logs/trapd.log | jq .
tail -5 /opt/docker/containers/trapd/trapd-logs/trapd-extra.log | jq .

# LDAP
tail -2 /tmp/trapd.log | jq 'select(.event=="login")'
# Expected: {"event":"login","user":"cn=admin,dc=example,dc=com","password":"hunter2","service":"ldap",...}

# SNMP
tail -2 /tmp/trapd.log | jq 'select(.event=="snmp")'
# Expected: {"event":"snmp","service":"snmp","src_ip":"...","version":"2c","oids":[...],...}

# SMB
tail -2 /tmp/trapd.log | jq 'select(.service=="smb")'
# Expected: the negotiate/login events with user/domain/workstation/hash
```
Note on the SNMP test

The test_snmp.py sends a GetRequest (not a Trap). The gosnmp.TrapListener in trapd's SNMP handler listens for Trap/Inform PDUs, not GetRequest. A GetRequest will be ignored by TrapListener. SNMP communities are not included in events because they are shared secrets.

### Expected login events:
- ftp: user: "alice", password: "hunter2"
- pop3: user: "bob", password: "secret"
- imap: user: "carol", password: "pw"
- redis: user: "default", password: "mypass" (inline) and user: "default", password: "secret" (RESP)
- postgres: user: "alice", password: "mypass", database: "testdb"
- mysql: user: "root", password: "", hash: "000102...13" (20 bytes hex)
- vnc: user: "", password: "", hash: "000102...0f" (16 bytes hex)
- rdp: user: "testuser", password: ""


## Extra honeypots (Cowrie, Mailoney)

The `tests/extra/` directory contains tests for honeypots that are **not**
part of trapd:

- `test_ssh.py` — SSH (Cowrie)
- `test_telnet.py` — Telnet (Cowrie)
- `test_smtp.py` — SMTP (Mailoney)

They are kept separate so `tests/test_all.py` (the trapd suite) never fails
just because you're running it against a host that doesn't have Cowrie or
Mailoney installed.

Run them:

```bash
python3 tests/extra/test_all_extra.py <host>
```

Ports default to 22, 23, 25. Override with TRAPD_SSH_PORT,
TRAPD_TELNET_PORT, TRAPD_SMTP_PORT, or -p.


