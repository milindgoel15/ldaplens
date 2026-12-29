//go:build linux

package platform

import (
	"os"
	"syscall"
)

func detectHost(r *Result) {
	elevated := os.Geteuid() == 0
	r.System.Elevated = &elevated

	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		r.addError("uname: " + err.Error())
	} else {
		var b []byte
		for _, c := range u.Machine {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		r.System.NativeArchitecture = Clean(string(b))
	}
	probeLinux(os.DirFS("/"), r)
}
