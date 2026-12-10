// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"fmt"
	"os"
	"strings"
)

const (
	unattendSetupParamsHeader = "[SetupParams]"
	unattendUserExecuteLine   = `UserExecute="a:\storePwd.exe -r"`
)

func splitLinesPreserve(s string) ([]string, string) {
	eol := "\r\n"
	if !strings.Contains(s, "\r\n") && strings.Contains(s, "\n") {
		eol = "\n"
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(norm, "\n"), eol
}

func hasSetupParamsUserExecute(text string) bool {
	lines, _ := splitLinesPreserve(text)
	inSetupParams := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSetupParams = strings.EqualFold(trimmed, unattendSetupParamsHeader)
			continue
		}
		if inSetupParams && strings.EqualFold(trimmed, unattendUserExecuteLine) {
			return true
		}
	}
	return false
}

func looksLikeUnattendTxt(text string) bool {
	lines, _ := splitLinesPreserve(text)
	hasGui := false
	hasUser := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.EqualFold(trimmed, "[GuiUnattended]") {
			hasGui = true
		} else if strings.EqualFold(trimmed, "[UserData]") {
			hasUser = true
		}
	}
	return hasGui && hasUser
}

func IsUnattendTxtPatched(filename string) (int, string, string) {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return 2, "NotFound", ""
	}
	hash256 := sha256File(contents)
	text := string(contents)

	if hasSetupParamsUserExecute(text) {
		return 1, "Patched", hash256
	}
	if looksLikeUnattendTxt(text) {
		return 0, "Unpatched", hash256
	}
	return 2, "Unknown", hash256
}

// 在 Pre-Vista 应答模板中注入 [SetupParams] UserExecute，使内置管理员在首次登录前即更名为自定义用户名
func patchUnattendTxtContent(text string) (string, bool) {
	if hasSetupParamsUserExecute(text) {
		return text, false
	}
	lines, eol := splitLinesPreserve(text)

	// 若已存在 [SetupParams] 节，优先更新其中的 UserExecute 或在其首行后插入
	setupIdx := -1
	existingKeyIdx := -1
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if setupIdx >= 0 {
				break
			}
			if strings.EqualFold(trimmed, unattendSetupParamsHeader) {
				setupIdx = i
			}
			continue
		}
		if setupIdx >= 0 {
			if eq := strings.IndexByte(trimmed, '='); eq > 0 {
				key := strings.TrimSpace(trimmed[:eq])
				if strings.EqualFold(key, "UserExecute") {
					existingKeyIdx = i
					break
				}
			}
		}
	}

	if existingKeyIdx >= 0 {
		lines[existingKeyIdx] = unattendUserExecuteLine
		return strings.Join(lines, eol), true
	}
	if setupIdx >= 0 {
		out := make([]string, 0, len(lines)+1)
		out = append(out, lines[:setupIdx+1]...)
		out = append(out, unattendUserExecuteLine)
		out = append(out, lines[setupIdx+1:]...)
		return strings.Join(out, eol), true
	}

	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines, "", unattendSetupParamsHeader, unattendUserExecuteLine, "")
	return strings.Join(lines, eol), true
}

func PatchUnattendTxt(filename string) (string, string) {
	contents := loadFile(filename)
	unpatched := sha256File(contents)

	updated, changed := patchUnattendTxtContent(string(contents))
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
	fmt.Printf("Patched %s with [SetupParams] %s\n", filename, unattendUserExecuteLine)
	return unpatched, patched
}
