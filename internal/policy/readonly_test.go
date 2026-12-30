// Package policy holds tests that enforce the security contract in SECURITY.md.
// They are a static guard against mistakes, not proof against a hostile author.
package policy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	// Never allowed: process execution, HTTP, mail, plugins, raw DLL loading.
	bannedImports = []string{"net/http", "net/smtp", "net/rpc", "plugin", "golang.org/x/sys/windows"}
	banned        = []string{
		"os.StartProcess", "os.Setenv", "os.Getenv", "os.LookupEnv", "os.Environ", "os.ExpandEnv",
		"syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", "syscall.CreateProcess",
		"syscall.RegSetValueEx", "syscall.RegCreateKeyEx", "syscall.RegDeleteKey", "syscall.RegDeleteValue",
		"syscall.NewLazyDLL", "syscall.LoadDLL", "syscall.LoadLibrary", "syscall.Syscall", "syscall.SyscallN",
		"net.Listen", "net.ListenTCP", "net.ListenUDP", "net.ListenPacket",
	}
	// Filesystem writes belong to the report writer only.
	writes = []string{
		"os.Create", "os.CreateTemp", "os.OpenFile", "os.WriteFile", "os.Mkdir", "os.MkdirAll",
		"os.MkdirTemp", "os.Remove", "os.RemoveAll", "os.Rename", "os.Truncate", "os.Chmod",
		"os.Chown", "os.Symlink", "os.Link",
	}
	// Network connections belong to the diagnostics only.
	dials = []string{"net.Dial", "net.DialTimeout", "net.Dialer", "net.DialTCP", "net.DialUDP", "tls.Dial", "tls.DialWithDialer"}
)

func TestSecurityContract(t *testing.T) {
	root := filepath.Join("..", "..")
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		for _, imp := range f.Imports {
			name, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(name, "/")
			if name == "os/exec" && !strings.HasPrefix(rel, "internal/sysexec/") {
				t.Errorf("%s imports os/exec", rel)
			}
			if slices.Contains(bannedImports, name) || strings.Contains(first, ".") {
				t.Errorf("%s imports %s", rel, name)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			use := pkg.Name + "." + sel.Sel.Name
			switch {
			case slices.Contains(banned, use):
				t.Errorf("%s uses %s", rel, use)
			case slices.Contains(writes, use) && !strings.HasPrefix(rel, "internal/reporting/"):
				t.Errorf("%s writes to disk with %s", rel, use)
			case slices.Contains(dials, use) && !strings.HasPrefix(rel, "internal/checks/"):
				t.Errorf("%s opens connections with %s", rel, use)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 15 {
		t.Fatalf("only %d source files scanned", files)
	}
}

func TestNoThirdPartyModules(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "require") {
		t.Error("go.mod gained a dependency; review it and update SECURITY.md")
	}
}

// Scripts may read the system. They must never change it or go online.
func TestPowerShellScriptIsReadOnly(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "collectors", "windows", "inspect.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	verbs := regexp.MustCompile(`(?i)\b([a-z]+)-([a-z]+)\b`)
	allowed := []string{"get", "convertto", "foreach", "where", "test", "new"}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range verbs.FindAllStringSubmatch(line, -1) {
			cmd := m[0]
			if strings.EqualFold(m[1], "new") && !strings.EqualFold(cmd, "New-Object") {
				t.Errorf("script uses %s", cmd)
			}
			if !slices.Contains(allowed, strings.ToLower(m[1])) && !strings.EqualFold(m[1], "non") {
				t.Errorf("script uses %s", cmd)
			}
		}
	}
	for _, bad := range []string{"Invoke-", "DownloadString", "Net.WebClient", "Start-Process", "Add-Type",
		".SetValue(", ".Delete(", "::Write", "Out-File", "> "} {
		if strings.Contains(string(b), bad) {
			t.Errorf("script contains %q", bad)
		}
	}
}
