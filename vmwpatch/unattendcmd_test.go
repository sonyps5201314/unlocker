// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnattendCmdPatchLifecycle(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "unattend.cmd")
	sample := strings.Join([]string{
		`if "%1"=="noInstallTools" (`,
		`   if exist %TEMP%\storePwd.exe start /min %TEMP%\storePwd.exe -i`,
		`) else (`,
		`   if "%1"=="noautoreboot" (`,
		`      start /min %TEMP%\upgrader.exe -p "/s /v\"/qr REBOOT=FORCE\""`,
		`   ) else (`,
		`      start /min %TEMP%\upgrader.exe -p "/s /v\"/qr REBOOT=FORCE REBOOTPROMPT=S\""`,
		`   )`,
		`)`,
		``,
	}, "\r\n")
	if err := os.WriteFile(f, []byte(sample), 0644); err != nil {
		t.Fatal(err)
	}

	flag, status, h1 := IsUnattendCmdPatched(f)
	if flag != 0 || status != "Unpatched" {
		t.Fatalf("expected Unpatched(0), got %s(%d)", status, flag)
	}

	u, p := PatchUnattendCmd(f)
	if u != h1 || u == p {
		t.Fatalf("unexpected hashes: u=%s p=%s h1=%s", u, p, h1)
	}

	flag, status, h2 := IsUnattendCmdPatched(f)
	if flag != 1 || status != "Patched" || h2 != p {
		t.Fatalf("expected Patched(1), got %s(%d)", status, flag)
	}

	data, _ := os.ReadFile(f)
	got := string(data)
	if strings.Count(got, `start "" /min "%TEMP%\storePwd.exe" -u "%TEMP%\upgrader.exe"`) != 2 {
		t.Fatalf("expected both upgrader branches wrapped:\n%s", got)
	}
	if !strings.Contains(got, `start "" /min "%TEMP%\storePwd.exe" -u "%TEMP%\upgrader.exe" -p "/s /v\"/qr REBOOT=FORCE REBOOTPROMPT=S\""`) {
		t.Fatalf("missing expected wrapped default branch:\n%s", got)
	}
	if !strings.Contains(got, "\r\n") {
		t.Fatalf("expected CRLF preserved")
	}

	// 再次补丁应保持幂等
	u2, p2 := PatchUnattendCmd(f)
	if u2 != p || p2 != p {
		t.Fatalf("expected idempotent patch, got u2=%s p2=%s", u2, p2)
	}
}

func TestUnattendCmdUnknownAndRealCopy(t *testing.T) {
	dir := t.TempDir()
	dummy := filepath.Join(dir, "dummy.cmd")
	_ = os.WriteFile(dummy, []byte("@echo hello\r\n"), 0644)
	flag, status, _ := IsUnattendCmdPatched(dummy)
	if flag != 2 || status != "Unknown" {
		t.Fatalf("expected Unknown(2), got %s(%d)", status, flag)
	}

	src := `C:\Program Files\VMware\VMware Workstation\Resources\unattend.cmd`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("unattend.cmd not found at %s: %v", src, err)
	}
	tmp := filepath.Join(dir, "unattend.cmd")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatal(err)
	}
	f, _, _ := IsUnattendCmdPatched(tmp)
	if f == 0 {
		PatchUnattendCmd(tmp)
		f, _, _ = IsUnattendCmdPatched(tmp)
	}
	if f != 1 {
		t.Fatalf("expected Patched(1) for real unattend.cmd copy, got %d", f)
	}
}
