// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnattendTxtPatchLifecycle(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "unattend.txt")
	sample := "[GuiUnattended]\r\nAdminPassword=*\r\n\r\n[UserData]\r\nFullName=\"\"\r\n"
	if err := os.WriteFile(f, []byte(sample), 0644); err != nil {
		t.Fatal(err)
	}

	flag, status, h1 := IsUnattendTxtPatched(f)
	if flag != 0 || status != "Unpatched" {
		t.Fatalf("expected Unpatched(0), got %s(%d)", status, flag)
	}

	u, p := PatchUnattendTxt(f)
	if u != h1 || u == p {
		t.Fatalf("unexpected hashes: u=%s p=%s h1=%s", u, p, h1)
	}

	flag, status, h2 := IsUnattendTxtPatched(f)
	if flag != 1 || status != "Patched" || h2 != p {
		t.Fatalf("expected Patched(1), got %s(%d)", status, flag)
	}

	data, _ := os.ReadFile(f)
	if !strings.Contains(string(data), "[SetupParams]\r\nUserExecute=\"a:\\storePwd.exe -r\"\r\n") {
		t.Fatalf("missing expected CRLF [SetupParams] block:\n%s", string(data))
	}

	// 再次补丁应保持幂等
	u2, p2 := PatchUnattendTxt(f)
	if u2 != p || p2 != p {
		t.Fatalf("expected idempotent patch, got u2=%s p2=%s", u2, p2)
	}
}

func TestUnattendTxtExistingSetupParamsAndUnknown(t *testing.T) {
	dir := t.TempDir()

	// 已有 [SetupParams] 节时直接插入
	f1 := filepath.Join(dir, "with_section.txt")
	in1 := "[GuiUnattended]\nAdminPassword=*\n[UserData]\nFullName=\"\"\n[SetupParams]\nSkipMissingFiles=Yes\n"
	_ = os.WriteFile(f1, []byte(in1), 0644)
	PatchUnattendTxt(f1)
	flag, _, _ := IsUnattendTxtPatched(f1)
	if flag != 1 {
		t.Fatalf("expected Patched(1) after inserting into existing [SetupParams]")
	}
	b1, _ := os.ReadFile(f1)
	if !strings.Contains(string(b1), "SkipMissingFiles=Yes") {
		t.Fatalf("lost existing SetupParams key:\n%s", string(b1))
	}

	// 非 unattend.txt 应返回 Unknown(2)
	f2 := filepath.Join(dir, "dummy.txt")
	_ = os.WriteFile(f2, []byte("hello world\n"), 0644)
	flag2, status2, _ := IsUnattendTxtPatched(f2)
	if flag2 != 2 || status2 != "Unknown" {
		t.Fatalf("expected Unknown(2), got %s(%d)", status2, flag2)
	}
}

func TestUnattendTxtPatchRealCopy(t *testing.T) {
	src := `C:\Program Files\VMware\VMware Workstation\Resources\unattend.txt`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("unattend.txt not found at %s: %v", src, err)
	}
	tmp := filepath.Join(t.TempDir(), "unattend.txt")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatal(err)
	}
	flag, _, _ := IsUnattendTxtPatched(tmp)
	if flag == 0 {
		PatchUnattendTxt(tmp)
		flag, _, _ = IsUnattendTxtPatched(tmp)
	}
	if flag != 1 {
		t.Fatalf("expected Patched(1) for real unattend.txt copy, got %d", flag)
	}
}
