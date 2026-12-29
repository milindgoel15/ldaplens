// Package ldapwire implements the two read-only LDAP operations the audit
// needs: an anonymous RootDSE search and the StartTLS extended request.
// It never sends a bind or credentials.
package ldapwire

import (
	"errors"
	"fmt"
	"io"
)

const (
	maxMessage  = 1 << 20
	maxMessages = 64
	maxValues   = 512

	tagInteger  = 0x02
	tagString   = 0x04
	tagBool     = 0x01
	tagEnum     = 0x0a
	tagSequence = 0x30
	tagSet      = 0x31

	opSearch    = 0x63
	opEntry     = 0x64
	opDone      = 0x65
	opReference = 0x73
	opExtended  = 0x77
	opExtResult = 0x78

	startTLSOID = "1.3.6.1.4.1.1466.20037"
)

var rootDSEAttributes = []string{
	"namingContexts", "defaultNamingContext", "dnsHostName", "supportedLDAPVersion",
	"supportedSASLMechanisms", "supportedExtension", "vendorName", "vendorVersion",
}

// ResultError is a non-success LDAP result returned by the server.
type ResultError struct {
	Code    int
	Message string
}

func (e *ResultError) Error() string {
	return fmt.Sprintf("LDAP result %d (%s) %q", e.Code, resultName(e.Code), e.Message)
}

func resultName(c int) string {
	names := map[int]string{
		1: "operationsError", 2: "protocolError", 8: "strongerAuthRequired",
		13: "confidentialityRequired", 49: "invalidCredentials",
		50: "insufficientAccessRights", 52: "unavailable", 53: "unwillingToPerform",
	}
	if n, ok := names[c]; ok {
		return n
	}
	return "other"
}

var errMalformed = errors.New("malformed LDAP response")

// StartTLS asks the server to upgrade. On nil error the caller must begin the
// TLS handshake on the same connection.
func StartTLS(rw io.ReadWriter) error {
	req := message(1, tlv(opExtended, tlv(0x80, []byte(startTLSOID))))
	if _, err := rw.Write(req); err != nil {
		return err
	}
	tag, body, err := readResponse(rw, 1)
	if err != nil {
		return err
	}
	if tag != opExtResult {
		return errMalformed
	}
	return parseResult(body)
}

// RootDSE reads the server's root entry anonymously. Attribute names are
// returned as the server spells them.
func RootDSE(rw io.ReadWriter) (map[string][]string, error) {
	var attrs []byte
	for _, a := range rootDSEAttributes {
		attrs = append(attrs, tlv(tagString, []byte(a))...)
	}
	var body []byte
	for _, part := range [][]byte{
		tlv(tagString, nil),              // base ""
		tlv(tagEnum, []byte{0}),          // scope base
		tlv(tagEnum, []byte{0}),          // never dereference
		tlv(tagInteger, []byte{1}),       // size limit
		tlv(tagInteger, []byte{10}),      // time limit
		tlv(tagBool, []byte{0}),          // values, not only types
		tlv(0x87, []byte("objectClass")), // present filter
		tlv(tagSequence, attrs),
	} {
		body = append(body, part...)
	}
	if _, err := rw.Write(message(1, tlv(opSearch, body))); err != nil {
		return nil, err
	}

	var entry map[string][]string
	for range maxMessages {
		tag, content, err := readResponse(rw, 1)
		if err != nil {
			return nil, err
		}
		switch tag {
		case opEntry:
			if entry, err = parseEntry(content); err != nil {
				return nil, err
			}
		case opReference:
		case opDone:
			if err := parseResult(content); err != nil {
				return nil, err
			}
			if entry == nil {
				return nil, errors.New("server returned no RootDSE entry")
			}
			return entry, nil
		default:
			return nil, errMalformed
		}
	}
	return nil, errors.New("too many LDAP messages")
}

func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	if n < 128 {
		out = append(out, byte(n))
	} else {
		var l []byte
		for v := n; v > 0; v >>= 8 {
			l = append([]byte{byte(v)}, l...)
		}
		out = append(append(out, 0x80|byte(len(l))), l...)
	}
	return append(out, content...)
}

func message(id byte, op []byte) []byte {
	return tlv(tagSequence, append(tlv(tagInteger, []byte{id}), op...))
}

// readElement reads exactly one element, so no TLS bytes are ever consumed.
func readElement(r io.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	if h[0]&0x1f == 0x1f {
		return 0, nil, errMalformed
	}
	n := int(h[1])
	if h[1]&0x80 != 0 {
		count := int(h[1] & 0x7f)
		if count == 0 || count > 4 {
			return 0, nil, errMalformed
		}
		l := make([]byte, count)
		if _, err := io.ReadFull(r, l); err != nil {
			return 0, nil, err
		}
		n = 0
		for _, b := range l {
			n = n<<8 | int(b)
		}
	}
	if n < 0 || n > maxMessage {
		return 0, nil, errors.New("LDAP message too large")
	}
	content := make([]byte, n)
	_, err := io.ReadFull(r, content)
	return h[0], content, err
}

type parser struct{ b []byte }

func (p *parser) next(want byte) ([]byte, error) {
	tag, content, err := p.any()
	if err != nil || tag != want {
		return nil, errMalformed
	}
	return content, nil
}

func (p *parser) any() (byte, []byte, error) {
	r := &sliceReader{p.b}
	tag, content, err := readElement(r)
	if err != nil {
		return 0, nil, errMalformed
	}
	p.b = r.b
	return tag, content, nil
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(out []byte) (int, error) {
	if len(s.b) == 0 && len(out) > 0 {
		return 0, io.EOF
	}
	n := copy(out, s.b)
	s.b = s.b[n:]
	return n, nil
}

// readResponse returns the protocol operation of the next message for id.
func readResponse(r io.Reader, id byte) (byte, []byte, error) {
	tag, content, err := readElement(r)
	if err != nil {
		return 0, nil, err
	}
	if tag != tagSequence {
		return 0, nil, errors.New("response is not LDAP")
	}
	p := parser{content}
	got, err := p.next(tagInteger)
	if err != nil {
		return 0, nil, err
	}
	if len(got) != 1 || got[0] != id {
		return 0, nil, errors.New("unexpected LDAP message ID; server may be disconnecting")
	}
	return p.any()
}

func parseResult(b []byte) error {
	p := parser{b}
	code, err := p.next(tagEnum)
	if err != nil || len(code) == 0 || len(code) > 2 {
		return errMalformed
	}
	n := 0
	for _, c := range code {
		n = n<<8 | int(c)
	}
	if _, err := p.next(tagString); err != nil {
		return err
	}
	msg, err := p.next(tagString)
	if err != nil {
		return err
	}
	if n != 0 {
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return &ResultError{Code: n, Message: string(msg)}
	}
	return nil
}

func parseEntry(b []byte) (map[string][]string, error) {
	p := parser{b}
	if _, err := p.next(tagString); err != nil {
		return nil, err
	}
	list, err := p.next(tagSequence)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	total := 0
	for attrs := (parser{list}); len(attrs.b) > 0; {
		one, err := attrs.next(tagSequence)
		if err != nil {
			return nil, err
		}
		a := parser{one}
		name, err := a.next(tagString)
		if err != nil {
			return nil, err
		}
		set, err := a.next(tagSet)
		if err != nil {
			return nil, err
		}
		for vals := (parser{set}); len(vals.b) > 0 && total < maxValues; total++ {
			v, err := vals.next(tagString)
			if err != nil {
				return nil, err
			}
			out[string(name)] = append(out[string(name)], string(v))
		}
	}
	return out, nil
}
