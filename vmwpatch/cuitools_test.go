// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCUIToolsISOPatchRealCopy(t *testing.T) {
	src := `C:\Program Files\VMware\VMware Workstation\vmwarecui.dll`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("VMware Workstation vmwarecui.dll not found at %s: %v", src, err)
	}

	tmp := filepath.Join(t.TempDir(), "vmwarecui.dll")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatalf("write copy failed: %v", err)
	}

	flag, status, h1 := IsCUIToolsISOPatched(tmp)
	if flag == 2 {
		t.Fatalf("real vmwarecui.dll returned Unknown status")
	}
	if flag == 0 {
		u, p := PatchCUIToolsISO(tmp)
		if u != h1 {
			t.Fatalf("unpatched hash mismatch: %s vs %s", u, h1)
		}
		if u == p {
			t.Fatalf("expected hash to change after patching vmwarecui.dll")
		}
		flag, status, _ = IsCUIToolsISOPatched(tmp)
	}
	if flag != 1 || status != "Patched" {
		t.Fatalf("expected Patched(1), got %s(%d)", status, flag)
	}

	// 验证幂等性
	u2, p2 := PatchCUIToolsISO(tmp)
	if u2 != p2 {
		t.Fatalf("expected idempotent patch, got %s -> %s", u2, p2)
	}
}

func TestEasyInstallPEExportLocateOnRealVMwareBase(t *testing.T) {
	src := `C:\Program Files\VMware\VMware Workstation\vmwarebase.dll`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("VMware Workstation vmwarebase.dll not found at %s: %v", src, err)
	}
	// 强制校验走 PE 导出表路径（不依赖固定锚点兜底）
	loc, ok := locateEasyInstallPatchViaPE(data)
	if !ok {
		t.Fatalf("locateEasyInstallPatchViaPE failed on real vmwarebase.dll")
	}
	if loc.status != easyInstallStatusUnpatched && loc.status != easyInstallStatusPatched {
		t.Fatalf("unexpected PE locate status: %d", loc.status)
	}

	// 也测试未打补丁的备份文件（若存在）
	bak := `G:\Open_Code\unlocker\build\backup\26.0.1.25688693\vmwarebase.dll`
	if bakData, err := os.ReadFile(bak); err == nil {
		bakLoc, ok := locateEasyInstallPatchViaPE(bakData)
		if !ok || bakLoc.status != easyInstallStatusUnpatched {
			t.Fatalf("expected Unpatched via PE on backup vmwarebase.dll, got ok=%v status=%d", ok, bakLoc.status)
		}
	}
}
