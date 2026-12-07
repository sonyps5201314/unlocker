// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedStorePwdPEHeader(t *testing.T) {
	machine, subsysMaj, subsysMin, ok := parsePEArchAndSubsys(compatStorePwd32)
	if !ok {
		t.Fatalf("embedded storePwd.exe is not a valid PE")
	}
	if machine != peMachineI386 {
		t.Fatalf("expected x86 machine 0x%x, got 0x%x", peMachineI386, machine)
	}
	if subsysMaj != 5 || subsysMin != 0 {
		t.Fatalf("expected subsystem version 5.0, got %d.%d", subsysMaj, subsysMin)
	}
}

func TestStorePwdPatchRealCopy(t *testing.T) {
	src := `C:\Program Files\VMware\VMware Workstation\Resources\storePwd.exe`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("VMware Workstation storePwd.exe not found at %s: %v", src, err)
	}

	tmp := filepath.Join(t.TempDir(), "storePwd.exe")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatalf("write copy failed: %v", err)
	}

	flag, status, h1 := IsStorePwdPatched(tmp)
	if flag == 2 {
		t.Fatalf("unexpected Unknown status for real storePwd.exe")
	}
	if flag == 0 {
		u, p := PatchStorePwd(tmp)
		if u != h1 {
			t.Fatalf("unpatched hash mismatch: %s vs %s", u, h1)
		}
		if u == p {
			t.Fatalf("expected hash to change after replacing storePwd.exe")
		}
		flag, status, _ = IsStorePwdPatched(tmp)
	}
	if flag != 1 || status != "Patched" {
		t.Fatalf("expected Patched(1), got %s(%d)", status, flag)
	}
}
