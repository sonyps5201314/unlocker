// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestEnsureWinPreVistaISOExisting(t *testing.T) {
	t.Setenv("UNLOCK_QUIET", "1")
	dir := t.TempDir()
	dst := filepath.Join(dir, "winPreVista.iso")
	orig := []byte("existing-iso-content")
	if err := os.WriteFile(dst, orig, 0644); err != nil {
		t.Fatal(err)
	}

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	oldMirrors := winPreVistaMirrors
	winPreVistaMirrors = []isoMirror{{label: "primary", url: srv.URL}}
	defer func() { winPreVistaMirrors = oldMirrors }()

	if err := EnsureWinPreVistaISO(filepath.Join(dir, "missing.iso"), dst); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("should not hit network when dst already exists")
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, orig) {
		t.Fatalf("existing file was modified")
	}
}

func TestEnsureWinPreVistaISOLocalCopy(t *testing.T) {
	t.Setenv("UNLOCK_QUIET", "1")
	dir := t.TempDir()
	src := filepath.Join(dir, "src.iso")
	dst := filepath.Join(dir, "dst.iso")
	payload := []byte("local-iso-payload")
	if err := os.WriteFile(src, payload, 0644); err != nil {
		t.Fatal(err)
	}

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	oldMirrors := winPreVistaMirrors
	winPreVistaMirrors = []isoMirror{{label: "primary", url: srv.URL}}
	defer func() { winPreVistaMirrors = oldMirrors }()

	if err := EnsureWinPreVistaISO(src, dst); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatalf("should copy local iso instead of downloading")
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("copied content mismatch: err=%v", err)
	}
}

func TestEnsureWinPreVistaISOFallbackAndFailure(t *testing.T) {
	t.Setenv("UNLOCK_QUIET", "1")
	payload := bytes.Repeat([]byte("ISO9660"), 1024)

	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvFail.Close()

	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	defer srvOK.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "winPreVista.iso")

	oldMirrors := winPreVistaMirrors
	winPreVistaMirrors = []isoMirror{
		{label: "primary-404", url: srvFail.URL},
		{label: "fallback-ok", url: srvOK.URL},
	}
	defer func() { winPreVistaMirrors = oldMirrors }()

	// 主源 404 时应自动回退到备源下载成功
	if err := EnsureWinPreVistaISO(filepath.Join(dir, "no-local.iso"), dst); err != nil {
		t.Fatalf("fallback download failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v", err)
	}
	if _, err := os.Stat(dst + ".download"); !os.IsNotExist(err) {
		t.Fatalf("temp .download file was not cleaned up")
	}

	// 全部源失败时应返回错误且不留下残缺文件
	dst2 := filepath.Join(dir, "winPreVista_404.iso")
	winPreVistaMirrors = []isoMirror{{label: "only-404", url: srvFail.URL}}
	if err := EnsureWinPreVistaISO(filepath.Join(dir, "no-local.iso"), dst2); err == nil {
		t.Fatalf("expected error when all mirrors fail")
	}
	if _, err := os.Stat(dst2); !os.IsNotExist(err) {
		t.Fatalf("failed download should not leave dst file")
	}
	if _, err := os.Stat(dst2 + ".download"); !os.IsNotExist(err) {
		t.Fatalf("failed download should not leave .download temp file")
	}
}

func TestEnsureWinX86ISOInteractiveChoice(t *testing.T) {
	t.Setenv("UNLOCK_QUIET", "")
	payload1 := []byte("yorkwaugh-12.4.9")
	payload2 := []byte("broadcom-12.4.7")
	payloadCustom := []byte("custom-mirror")

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload1)))
		_, _ = w.Write(payload1)
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload2)))
		_, _ = w.Write(payload2)
	}))
	defer srv2.Close()

	srvCustom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payloadCustom)))
		_, _ = w.Write(payloadCustom)
	}))
	defer srvCustom.Close()

	oldMirrors := winX86Mirrors
	oldStdin := stdinReader
	winX86Mirrors = []isoMirror{
		{label: "YorkWaugh", url: srv1.URL},
		{label: "Broadcom", url: srv2.URL},
	}
	defer func() {
		winX86Mirrors = oldMirrors
		stdinReader = oldStdin
	}()

	dir := t.TempDir()

	// 直接回车 -> 默认使用 YorkWaugh (选项 1)
	stdinReader = strings.NewReader("\n")
	dst1 := filepath.Join(dir, "default.iso")
	if err := EnsureWinX86ISO(filepath.Join(dir, "missing.iso"), dst1); err != nil {
		t.Fatalf("default choice failed: %v", err)
	}
	if got, _ := os.ReadFile(dst1); !bytes.Equal(got, payload1) {
		t.Fatalf("expected YorkWaugh payload, got %q", string(got))
	}

	// 选择 2 -> Broadcom
	stdinReader = strings.NewReader("2\n")
	dst2 := filepath.Join(dir, "broadcom.iso")
	if err := EnsureWinX86ISO(filepath.Join(dir, "missing.iso"), dst2); err != nil {
		t.Fatalf("choice 2 failed: %v", err)
	}
	if got, _ := os.ReadFile(dst2); !bytes.Equal(got, payload2) {
		t.Fatalf("expected Broadcom payload, got %q", string(got))
	}

	// 选择 3 -> 自定义 URL
	stdinReader = strings.NewReader("3\n" + srvCustom.URL + "\n")
	dst3 := filepath.Join(dir, "custom.iso")
	if err := EnsureWinX86ISO(filepath.Join(dir, "missing.iso"), dst3); err != nil {
		t.Fatalf("choice 3 failed: %v", err)
	}
	if got, _ := os.ReadFile(dst3); !bytes.Equal(got, payloadCustom) {
		t.Fatalf("expected custom payload, got %q", string(got))
	}

	// 选择 0 -> 跳过下载
	stdinReader = strings.NewReader("0\n")
	dst0 := filepath.Join(dir, "skip.iso")
	if err := EnsureWinX86ISO(filepath.Join(dir, "missing.iso"), dst0); err != nil {
		t.Fatalf("choice 0 should not return error: %v", err)
	}
	if _, err := os.Stat(dst0); !os.IsNotExist(err) {
		t.Fatalf("choice 0 should not create dst file")
	}
}
