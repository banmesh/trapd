package proto

func clip(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	// latin-1 faithful: one rune per byte. See log.SafeField for the b64 alternative.
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func printable(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 32 && c < 127 && c != '\'' && c != '"' && c != '\\' {
			out[i] = c
		} else {
			out[i] = '?'
		}
	}
	return string(out)
}
