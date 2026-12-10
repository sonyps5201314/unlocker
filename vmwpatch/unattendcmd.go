// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"fmt"
	"os"
	"strings"
)

const (
	unattendCmdWrapperMarker = `"%TEMP%\storePwd.exe" -u "%TEMP%\upgrader.exe"`
)

func matchUpgraderLaunchLine(raw string) (indent string, args string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	prefixes := []string{
		`start /min %temp%\upgrader.exe`,
		`start /min "%temp%\upgrader.exe"`,
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			rest := trimmed[len(p):]
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				continue
			}
			leadLen := len(raw) - len(strings.TrimLeft(raw, " \t"))
			return raw[:leadLen], strings.TrimSpace(rest), true
		}
	}
	return "", "", false
}

func hasUnattendCmdWrapper(text string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(unattendCmdWrapperMarker))
}

func looksLikeUnattendCmd(text string) bool {
	lines, _ := splitLinesPreserve(text)
	for _, raw := range lines {
		if _, _, ok := matchUpgraderLaunchLine(raw); ok {
			return true
		}
	}
	return false
}

func IsUnattendCmdPatched(filename string) (int, string, string) {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return 2, "NotFound", ""
	}
	hash256 := sha256File(contents)
	text := string(contents)

	if hasUnattendCmdWrapper(text) {
		return 1, "Patched", hash256
	}
	if looksLikeUnattendCmd(text) {
		return 0, "Unpatched", hash256
	}
	return 2, "Unknown", hash256
}

// 改写 unattend.cmd 的 upgrader.exe 启动语句，经由 storePwd.exe -u 托管以便 Pre-Vista 缺 MSI 3.1 时在报错前自动重试
func patchUnattendCmdContent(text string) (string, bool) {
	if hasUnattendCmdWrapper(text) {
		return text, false
	}
	lines, eol := splitLinesPreserve(text)
	out := make([]string, 0, len(lines)+8)
	changed := false

	for _, raw := range lines {
		indent, args, ok := matchUpgraderLaunchLine(raw)
		if !ok {
			out = append(out, raw)
			continue
		}
		changed = true
		wrapped := fmt.Sprintf(`%s   start "" /min %s`, indent, unattendCmdWrapperMarker)
		if args != "" {
			wrapped += " " + args
		}
		out = append(out,
			indent+`if exist "%TEMP%\storePwd.exe" (`,
			wrapped,
			indent+`) else (`,
			indent+"   "+strings.TrimSpace(raw),
			indent+`)`,
		)
	}

	if !changed {
		return text, false
	}
	return strings.Join(out, eol), true
}

func PatchUnattendCmd(filename string) (string, string) {
	contents := loadFile(filename)
	unpatched := sha256File(contents)

	updated, changed := patchUnattendCmdContent(string(contents))
	if !changed {
		return unpatched, unpatched
	}
	outBytes := []byte(updated)

	fi, statErr := os.Stat(filename)
	if statErr == nil {
		_ = os.Chmod(filename, 0644)
	}
	if err := os.WriteFile(filename, outBytes, 0644); err != nil {
		panic(err)
	}
	if statErr == nil {
		_ = os.Chmod(filename, fi.Mode())
	}

	patched := sha256File(outBytes)
	fmt.Printf("Patched %s to wrap upgrader.exe via storePwd.exe -u\n", filename)
	return unpatched, patched
}
