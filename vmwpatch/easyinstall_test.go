// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// 从 VMware Workstation 26.0.1 (build-25688693) vmwarebase.dll 提取的 AutoInstall_IsSupportedWindows 原始字节
const sampleAutoInstallFuncHex = "" +
	"4C8BDC49895B08574883EC50488D054D" +
	"E70900488BF9498943D0488D1DFFBE0D" +
	"00488D0580E9090049895BC8498943D8" +
	"488D0551EC0900498943E0488D05D6AB" +
	"2200498943E8488D05DBAB2200498943" +
	"F04863411083F837771048B900000000" +
	"00608900480FA3C17260488B0F488D15" +
	"F4F10D00E8A73CC3FF4885C07510488B" +
	"0F488BD3E8973CC3FF4885C07414488B" +
	"0F488D15145E1700E8833CC3FF4885C0" +
	"742833DB0F1F40000F1F840000000000" +
	"488B54DC20488B0FE8E341BFFF84C075" +
	"1648FFC34883FB0672E632C0488B5C24" +
	"604883C4505FC3488B5C2460B0014883" +
	"C4505FC3CCCCCCCCCCCCCCCCCCCCCCCC"

func TestEasyInstallPatchLifecycle(t *testing.T) {
	raw, err := hex.DecodeString(sampleAutoInstallFuncHex)
	if err != nil {
		t.Fatalf("decode sample hex failed: %v", err)
	}

	tmp := filepath.Join(t.TempDir(), "vmwarebase.dll")
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		t.Fatalf("write temp file failed: %v", err)
	}

	flag, status, h1 := IsEasyInstallPatched(tmp)
	if flag != 0 || status != "Unpatched" {
		t.Fatalf("expected Unpatched(0), got %s(%d)", status, flag)
	}

	unpatched, patched := PatchEasyInstall(tmp)
	if unpatched != h1 {
		t.Fatalf("unpatched hash mismatch: %s vs %s", unpatched, h1)
	}
	if patched == unpatched {
		t.Fatalf("expected file hash to change after patching")
	}

	flag, status, h2 := IsEasyInstallPatched(tmp)
	if flag != 1 || status != "Patched" || h2 != patched {
		t.Fatalf("expected Patched(1) with hash %s, got %s(%d) %s", patched, status, flag, h2)
	}

	// 再次调用应保持幂等不修改文件
	u2, p2 := PatchEasyInstall(tmp)
	if u2 != patched || p2 != patched {
		t.Fatalf("expected idempotent patch, got %s -> %s", u2, p2)
	}
}

func TestEasyInstallPatchUnknownBinary(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "dummy.bin")
	if err := os.WriteFile(tmp, bytes.Repeat([]byte{0x90}, 256), 0644); err != nil {
		t.Fatalf("write dummy file failed: %v", err)
	}

	flag, status, h1 := IsEasyInstallPatched(tmp)
	if flag != 2 || status != "Unknown" {
		t.Fatalf("expected Unknown(2), got %s(%d)", status, flag)
	}

	u, p := PatchEasyInstall(tmp)
	if u != h1 || p != h1 {
		t.Fatalf("expected unknown binary untouched")
	}
}

func TestEasyInstallPatchRealVMwareBaseCopy(t *testing.T) {
	src := `C:\Program Files\VMware\VMware Workstation\vmwarebase.dll`
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("VMware Workstation not installed at %s: %v", src, err)
	}

	tmp := filepath.Join(t.TempDir(), "vmwarebase.dll")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatalf("write copy failed: %v", err)
	}

	flag, status, _ := IsEasyInstallPatched(tmp)
	if flag == 2 {
		t.Fatalf("real vmwarebase.dll returned Unknown status")
	}
	if flag == 0 {
		u, p := PatchEasyInstall(tmp)
		if u == p {
			t.Fatalf("real vmwarebase.dll copy hash did not change")
		}
		flag, status, _ = IsEasyInstallPatched(tmp)
	}
	if flag != 1 || status != "Patched" {
		t.Fatalf("expected Patched(1), got %s(%d)", status, flag)
	}
}
