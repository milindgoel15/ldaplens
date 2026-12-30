package checks

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"ldaplens-audit/internal/models"
)

// dial connects and binds the connection's lifetime to ctx and timeout.
func dial(ctx context.Context, address string, timeout time.Duration) (net.Conn, func(), error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	return conn, func() { stop(); conn.Close() }, nil
}

// classifyNetError names a transport failure.
func classifyNetError(err error) string {
	var errno syscall.Errno
	windowsCode := func(code uintptr) bool {
		return runtime.GOOS == "windows" && errors.As(err, &errno) && uintptr(errno) == code
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || windowsCode(10061):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET) || windowsCode(10054):
		return "reset"
	case errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "closed by server"
	}
	return "error"
}

// checkTCP reports whether the endpoint accepts connections.
func checkTCP(ctx context.Context, r *Recorder, ep Endpoint, timeout time.Duration) bool {
	start := time.Now()
	conn, closer, err := dial(ctx, ep.Address(), timeout)
	if err == nil {
		defer closer()
		r.Add("tcp.connect", "tcp", "TCP connect", models.StatusPass, "connection accepted", nil,
			ev("tcp", "connected to %s in %s", conn.RemoteAddr(), time.Since(start).Round(time.Millisecond)))
		return true
	}
	kind := classifyNetError(err)
	p := &Problem{
		Severity: models.SeverityHigh, Confidence: models.ConfidenceConfirmed,
		Explanation: "No TCP connection could be made from this host.",
		Cause:       "Unknown network failure.",
		Remediation: "Check routing and the server address.",
	}
	switch kind {
	case "refused":
		p.Cause = "Nothing listens on this port, or a device actively rejects it."
		p.Remediation = "Confirm the directory service is running and configured for this port."
	case "timeout":
		p.Cause = "Possibly a firewall dropping packets, or an unreachable host."
		p.Remediation = "Check host and network firewalls, then routing."
	case "reset":
		p.Cause = "The server or a middlebox reset the connection."
		p.Remediation = "Review server logs and any inspecting network device."
	}
	// An automatic local probe cannot know whether the port is meant to be open.
	if ep.Local {
		p.Severity = models.SeverityWarning
		p.Explanation = "This local port did not accept a connection. It may be intentionally disabled."
	}
	r.Add("tcp.connect", "tcp", "TCP connect", "", "connection "+kind, p, ev("tcp", "%v", err))
	return false
}
