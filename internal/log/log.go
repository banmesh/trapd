package log

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type Logger struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	enc      *json.Encoder
	maxBytes int64 // 0 = no rotation
	maxFiles int   // number of .1 .. .N backups to keep
	size     int64 // current size of the active file
}

func Open(path string, maxBytes int64, maxFiles int) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Logger{
		path:     path,
		f:        f,
		enc:      json.NewEncoder(f),
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		size:     info.Size(),
	}, nil
}

func (l *Logger) Event(event string, fields map[string]any) {
	rec := make(map[string]any, len(fields)+2)
	rec["ts"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	rec["event"] = event
	for k, v := range fields {
		rec[k] = v
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxBytes == 0 {
		_ = l.enc.Encode(rec)
		return
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if l.size > 0 && l.size+int64(len(line))+1 > l.maxBytes {
		if err := l.rotateLocked(); err != nil {
			fmt.Fprintf(os.Stderr, "trapd: log rotate failed: %v\n", err)
		}
	}
	line = append(line, '\n')
	n, err := l.f.Write(line)
	l.size += int64(n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trapd: log write failed: %v\n", err)
	}
}

func (l *Logger) rotateLocked() error {
	if l.maxFiles <= 0 {
		if err := l.f.Truncate(0); err != nil {
			return err
		}
		if _, err := l.f.Seek(0, 0); err != nil {
			return err
		}
		l.size = 0
		return nil
	}

	for i := l.maxFiles - 1; i >= 1; i-- {
		oldName := fmt.Sprintf("%s.%d", l.path, i)
		newName := fmt.Sprintf("%s.%d", l.path, i+1)
		_ = os.Rename(oldName, newName)
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return err
	}
	_ = os.Remove(fmt.Sprintf("%s.%d", l.path, l.maxFiles+1))

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	old := l.f
	l.f = f
	l.enc = json.NewEncoder(f)
	l.size = 0
	if err := old.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "trapd: close rotated log: %v\n", err)
	}
	return nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
