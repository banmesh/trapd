package proto

import "trapd/internal/conn"

type Handler func(*conn.Conn) error

var Registry = map[string]Handler{
	"ftp":       FTP,
	"pop3":      POP3,
	"imap":      IMAP,
	"redis":     Redis,
	"postgres":  Postgres,
	"mysql":     MySQL,
	"vnc":       VNC,
	"rdp":       RDP,
	"memcached": Memcached,
	"raw":       Raw,
	"smb":       SMB,
	"ldap":      LDAP,
	"ldaps":     LDAP,
	"rsync":     Rsync,
	"mssql":     MSSQL,
	"socks":     SOCKS,
}
