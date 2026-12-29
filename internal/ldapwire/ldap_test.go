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
