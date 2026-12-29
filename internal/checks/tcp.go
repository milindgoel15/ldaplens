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
func checkTCP(ctx context.Context, r *recorder, ep Endpoint, timeout time.Duration) bool {
	start := time.Now()
	conn, closer, err := dial(ctx, ep.Address(), timeout)
	if err == nil {
		defer closer()
		r.add("tcp.connect", "tcp", "TCP connect", models.StatusPass, "connection accepted", nil,
			ev("tcp", "connected to %s in %s", conn.RemoteAddr(), time.Since(start).Round(time.Millisecond)))
		return true
	}
	kind := classifyNetError(err)
	p := &problem{
		severity: models.SeverityHigh, confidence: models.ConfidenceConfirmed,
		explanation: "No TCP connection could be made from this host.",
		cause:       "Unknown network failure.",
		remediation: "Check routing and the server address.",
	}
	switch kind {
	case "refused":
		p.cause = "Nothing listens on this port, or a device actively rejects it."
		p.remediation = "Confirm the directory service is running and configured for this port."
	case "timeout":
		p.cause = "Possibly a firewall dropping packets, or an unreachable host."
		p.remediation = "Check host and network firewalls, then routing."
	case "reset":
		p.cause = "The server or a middlebox reset the connection."
		p.remediation = "Review server logs and any inspecting network device."
	}
	// An automatic local probe cannot know whether the port is meant to be open.
	if ep.Local {
		p.severity = models.SeverityWarning
		p.explanation = "This local port did not accept a connection. It may be intentionally disabled."
	}
	r.add("tcp.connect", "tcp", "TCP connect", "", "connection "+kind, p, ev("tcp", "%v", err))
	return false
}
