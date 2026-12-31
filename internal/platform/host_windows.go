//go:build windows

package platform

import (
	"syscall"
	"unsafe"
)

func detectHost(r *Result) {
	if e, err := isElevated(); err != nil {
		r.addError("privilege check: " + err.Error())
	} else {
		r.System.Elevated = &e
	}

	read := func(key, value string) string {
		s, err := regString(key, value)
		if err != nil {
			r.addError("registry " + key + `\` + value + ": " + err.Error())
		}
		return s
	}
	const current = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	r.System.SystemRoot = read(current, "SystemRoot")
	// Workgroup machines have no domain, so a missing value is not an error.
	domain, _ := regString(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "Domain")
	classifyWindows(windowsFacts{
		DNSDomain:    domain,
		ProductName:  read(current, "ProductName"),
		Build:        read(current, "CurrentBuildNumber"),
		ProductType:  read(`SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType"),
		ProcessorEnv: read(`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "PROCESSOR_ARCHITECTURE"),
	}, r)
}

func isElevated() (bool, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false, err
	}
	defer token.Close()
	var elevation, n uint32
	err = syscall.GetTokenInformation(token, syscall.TokenElevation,
		(*byte)(unsafe.Pointer(&elevation)), uint32(unsafe.Sizeof(elevation)), &n)
	return elevation != 0, err
}

// regString reads a REG_SZ value from HKLM with read-only access.
func regString(path, name string) (string, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	const wow64Key64 = 0x0100 // never read the redirected 32-bit view
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_QUERY_VALUE|wow64Key64, &h); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)

	buf := make([]uint16, 512)
	size := uint32(len(buf) * 2)
	var typ uint32
	if err := syscall.RegQueryValueEx(h, n, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return "", err
	}
	if typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ {
		return "", syscall.EINVAL
	}
	return syscall.UTF16ToString(buf[:size/2]), nil
}
