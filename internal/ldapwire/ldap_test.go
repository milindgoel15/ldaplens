package ldapwire

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type rw struct {
	io.Reader
	io.Writer
}

func reply(b []byte) rw { return rw{bytes.NewReader(b), io.Discard} }

func TestStartTLSResult(t *testing.T) {
	refused := message(1, tlv(opExtResult, append(append(tlv(tagEnum, []byte{2}), tlv(tagString, nil)...), tlv(tagString, []byte("no"))...)))
	var re *ResultError
	if err := StartTLS(reply(refused)); !errors.As(err, &re) || re.Code != 2 {
		t.Fatalf("got %v", err)
	}
}

// The client must only ever send a search or StartTLS, never a bind or write.
func TestOnlyReadOperationsAreSent(t *testing.T) {
	for name, call := range map[string]func(io.ReadWriter){
		"search":   func(c io.ReadWriter) { RootDSE(c) },
		"starttls": func(c io.ReadWriter) { StartTLS(c) },
	} {
		var sent bytes.Buffer
		call(rw{bytes.NewReader(nil), &sent})
		_, body, err := readElement(&sent)
		if err != nil || sent.Len() != 0 {
			t.Fatal(name, "expected exactly one message")
		}
		p := parser{body}
		p.next(tagInteger)
		if op, _, _ := p.any(); op != opSearch && op != opExtended {
			t.Errorf("%s sent operation %#x", name, op)
		}
	}
}

func FuzzResponses(f *testing.F) {
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n"))
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Add(message(1, tlv(opEntry, []byte{4, 0, 0x30, 2, 0x30, 0})))
	f.Add(message(1, tlv(opDone, []byte{10, 1, 0, 4, 0, 4, 0})))
	f.Fuzz(func(t *testing.T, b []byte) {
		RootDSE(reply(b))
		StartTLS(reply(b))
	})
}
