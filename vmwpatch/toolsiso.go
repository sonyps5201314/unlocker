// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	WinPreVistaISOURLYorkWaugh = "https://github.com/YorkWaugh/vmware_tools_backup/releases/download/Archives/winPreVista.iso"
	WinPreVistaISOURLBroadcom  = "https://packages-prod.broadcom.com/tools/frozen/windows/winPreVista.iso"
	WinX86ISOURLYorkWaugh      = "https://github.com/YorkWaugh/vmware_tools_backup/releases/download/Archives/windows-x86.iso"
	WinX86ISOURLBroadcom       = "https://packages-prod.broadcom.com/tools/frozen/windows/windows-x86.iso"
)

type isoMirror struct {
	label string
	url   string
}

var (
	winPreVistaMirrors = []isoMirror{
		{label: "GitHub backup (YorkWaugh, 10.0.12-14792880)", url: WinPreVistaISOURLYorkWaugh},
		{label: "Broadcom official", url: WinPreVistaISOURLBroadcom},
	}
	winX86Mirrors = []isoMirror{
		{label: "GitHub backup (YorkWaugh, 12.4.9-24964244)", url: WinX86ISOURLYorkWaugh},
		{label: "Broadcom official (may require mirror/P2P downloader)", url: WinX86ISOURLBroadcom},
	}
	stdinReader io.Reader = os.Stdin
)

func isNonEmptyFile(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

func DownloadFile(url, dstPath string) error {
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
	}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "unlocker/"+VERSION)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}

	tmpPath := dstPath + ".download"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	name := filepath.Base(dstPath)
	total := resp.ContentLength
	var written int64
	lastPct := -10
	buf := make([]byte, 64*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			nw, writeErr := out.Write(buf[:n])
			if writeErr != nil {
				return writeErr
			}
			written += int64(nw)
			if total > 0 {
				pct := int(written * 100 / total)
				if pct >= lastPct+10 || pct == 100 {
					fmt.Printf("\rDownloading %s: %d%% (%.1f / %.1f MB)",
						name, pct, float64(written)/(1024*1024), float64(total)/(1024*1024))
					lastPct = pct
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if total > 0 {
		fmt.Println()
		if written != total {
			return fmt.Errorf("incomplete download: got %d of %d bytes", written, total)
		}
	}
	if written == 0 {
		return fmt.Errorf("downloaded file is empty")
	}

	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func printManualDownloadHints(name, dstPath, usageHint string, mirrors []isoMirror) {
	fmt.Printf("  For %s, download manually (or via a mirror/P2P downloader) from:\n", usageHint)
	for _, m := range mirrors {
		fmt.Printf("    - %s:\n      %s\n", m.label, m.url)
	}
	fmt.Printf("  and save it to: %s\n", dstPath)
}

func readLine(r io.Reader) string {
	var buf []byte
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(string(buf))
}

// 解析待尝试的下载链接列表：优先环境变量，其次交互菜单（默认 YorkWaugh 并可回退），静默模式直接按默认顺序尝试
func resolveDownloadURLs(name, envOverride string, mirrors []isoMirror) ([]isoMirror, bool) {
	if custom := strings.TrimSpace(os.Getenv(envOverride)); custom != "" {
		return []isoMirror{{label: envOverride, url: custom}}, false
	}

	switch strings.ToLower(strings.TrimSpace(os.Getenv("UNLOCK_ISO_SOURCE"))) {
	case "skip":
		return nil, true
	case "broadcom":
		if len(mirrors) >= 2 {
			return []isoMirror{mirrors[1]}, false
		}
	case "yorkwaugh":
		return mirrors, false
	}

	if os.Getenv("UNLOCK_QUIET") == "1" {
		return mirrors, false
	}

	fmt.Printf("\n%s not found. Select download source:\n", name)
	for i, m := range mirrors {
		defTag := ""
		if i == 0 {
			defTag = " [default]"
		}
		fmt.Printf("  [%d] %s%s\n      %s\n", i+1, m.label, defTag, m.url)
	}
	customIdx := len(mirrors) + 1
	fmt.Printf("  [%d] Enter custom URL\n", customIdx)
	fmt.Printf("  [0] Skip download\n")
	fmt.Printf("Choice [1]: ")

	choice := readLine(stdinReader)

	switch choice {
	case "", "1":
		return mirrors, false
	case "0":
		return nil, true
	}

	for i := 1; i < len(mirrors); i++ {
		if choice == fmt.Sprintf("%d", i+1) {
			return []isoMirror{mirrors[i]}, false
		}
	}

	if choice == fmt.Sprintf("%d", customIdx) {
		fmt.Printf("Enter URL for %s: ", name)
		customURL := readLine(stdinReader)
		if customURL == "" {
			return nil, true
		}
		return []isoMirror{{label: "Custom URL", url: customURL}}, false
	}

	fmt.Printf("Invalid choice %q, using default source\n", choice)
	return mirrors, false
}

func ensureToolsISO(name, envOverride, srcPath, dstPath, usageHint string, mirrors []isoMirror) error {
	if dstPath == "" {
		return nil
	}
	if isNonEmptyFile(dstPath) {
		fmt.Printf("%s already exists, skipping\n", dstPath)
		return nil
	}
	if isNonEmptyFile(srcPath) {
		_, err := CopyFile(srcPath, dstPath)
		return err
	}
	if os.Getenv("UNLOCK_NO_DOWNLOAD") == "1" {
		fmt.Printf("Warning: %s is missing (download skipped because UNLOCK_NO_DOWNLOAD=1)\n", dstPath)
		printManualDownloadHints(name, dstPath, usageHint, mirrors)
		return nil
	}

	candidates, skipped := resolveDownloadURLs(name, envOverride, mirrors)
	if skipped || len(candidates) == 0 {
		fmt.Printf("Skipping download of %s\n", name)
		printManualDownloadHints(name, dstPath, usageHint, mirrors)
		return nil
	}

	var lastErr error
	for i, c := range candidates {
		fmt.Printf("Downloading %s from %s...\n", name, c.label)
		fmt.Printf("  URL: %s\n", c.url)
		err := DownloadFile(c.url, dstPath)
		if err == nil {
			fmt.Printf("Saved %s\n", dstPath)
			return nil
		}
		lastErr = err
		fmt.Printf("Warning: failed to download %s from %s: %v\n", name, c.label, err)
		if i+1 < len(candidates) {
			fmt.Printf("Trying fallback source...\n")
		}
	}

	printManualDownloadHints(name, dstPath, usageHint, mirrors)
	return lastErr
}

func EnsureWinPreVistaISO(srcPath, dstPath string) error {
	return ensureToolsISO(
		"winPreVista.iso",
		"UNLOCK_WINPREVISTA_URL",
		srcPath,
		dstPath,
		"Win2000/XP/Server 2003 Easy Install VMware Tools",
		winPreVistaMirrors,
	)
}

func EnsureWinX86ISO(srcPath, dstPath string) error {
	return ensureToolsISO(
		"windows-x86.iso",
		"UNLOCK_WINX86_URL",
		srcPath,
		dstPath,
		"32-bit Vista/7/8/10 Easy Install VMware Tools",
		winX86Mirrors,
	)
}

func CheckToolsISOStatus(dstPath string) (bool, int64) {
	if dstPath == "" {
		return false, 0
	}
	fi, err := os.Stat(dstPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return false, 0
	}
	return true, fi.Size()
}
