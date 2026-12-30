package linux

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"strings"
)

// Only these settings are kept. Everything else, including any password hash,
// is discarded while parsing.
var wanted = map[string]string{
	"tlscertificatefile":    "certificate",
	"tlscertificatekeyfile": "key",
	"tlscacertificatefile":  "ca",
	"tlscacertificatepath":  "capath",
	"tlsciphersuite":        "ciphers",
	"tlsprotocolmin":        "protocolmin",
	"tlsverifyclient":       "verifyclient",
	"security":              "security",
}

// logicalLines joins continuation lines.
func logicalLines(b []byte, continues func(string) (string, bool)) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := continues(line); ok && len(out) > 0 {
			out[len(out)-1] += rest
			continue
		}
		out = append(out, line)
	}
	return out
}

// parseLDIF reads cn=config.ldif.
func parseLDIF(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range logicalLines(b, func(s string) (string, bool) {
		return strings.CutPrefix(s, " ")
	}) {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		key, ok := wanted[strings.TrimPrefix(strings.ToLower(name), "olc")]
		if !ok {
			continue
		}
		if enc, isB64 := strings.CutPrefix(value, ":"); isB64 {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
			if err != nil {
				continue
			}
			value = string(dec)
		}
		out[key] = strings.TrimSpace(value)
	}
	return out
}

// parseSlapdConf reads the traditional format. Included files are not followed.
func parseSlapdConf(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range logicalLines(b, func(s string) (string, bool) {
		if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t") {
			return s, true
		}
		return "", false
	}) {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if key, ok := wanted[strings.ToLower(f[0])]; ok {
			out[key] = strings.Trim(strings.Join(f[1:], " "), `"`)
		}
	}
	return out
}
