//go:build !linux && !windows

package platform

func detectHost(r *Result) {
	r.addError("unsupported operating system: " + r.System.OS)
}
