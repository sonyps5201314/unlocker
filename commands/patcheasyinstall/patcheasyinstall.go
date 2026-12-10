// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drdonk/golocker/vmwpatch"
)

func main() {
	fmt.Printf("PatchEasyInstall %s\n", vmwpatch.VERSION)
	fmt.Printf("=======================\n")

	var filename string
	if len(os.Args) < 2 {
		fmt.Printf("Please pass a file name (vmwarebase.dll, vmwarecui.dll, storePwd.exe, unattend.txt or unattend.cmd)!\n")
		return
	}
	filename = os.Args[1]
	fmt.Printf("Filename: %s\n\n", filename)

	baseName := filepath.Base(filename)
	isStorePwd := strings.EqualFold(baseName, "storePwd.exe")
	isUnattendTxt := strings.EqualFold(baseName, "unattend.txt")
	isUnattendCmd := strings.EqualFold(baseName, "unattend.cmd")
	isCUI := strings.EqualFold(baseName, "vmwarecui.dll")
	var patchFlag int
	var hash256 string
	switch {
	case isStorePwd:
		patchFlag, _, hash256 = vmwpatch.IsStorePwdPatched(filename)
	case isUnattendTxt:
		patchFlag, _, hash256 = vmwpatch.IsUnattendTxtPatched(filename)
	case isUnattendCmd:
		patchFlag, _, hash256 = vmwpatch.IsUnattendCmdPatched(filename)
	case isCUI:
		patchFlag, _, hash256 = vmwpatch.IsCUIToolsISOPatched(filename)
	default:
		patchFlag, _, hash256 = vmwpatch.IsEasyInstallPatched(filename)
	}

	switch patchFlag {
	case 0:
		var unpatched, patched string
		switch {
		case isStorePwd:
			unpatched, patched = vmwpatch.PatchStorePwd(filename)
		case isUnattendTxt:
			unpatched, patched = vmwpatch.PatchUnattendTxt(filename)
		case isUnattendCmd:
			unpatched, patched = vmwpatch.PatchUnattendCmd(filename)
		case isCUI:
			unpatched, patched = vmwpatch.PatchCUIToolsISO(filename)
		default:
			unpatched, patched = vmwpatch.PatchEasyInstall(filename)
		}
		fmt.Printf("\nSHA256\nunpatched: %s\npatched:   %s\n", unpatched, patched)
	case 1:
		fmt.Printf("File %s is already patched\n", filename)
		fmt.Printf("Patch Status: %d\nSHA256: %s\n", patchFlag, hash256)
	case 2:
		fmt.Printf("File %s is in an indeterminate or unsupported state\n", filename)
	default:
		fmt.Printf("Unknown issue with filename %s\n", filename)
	}
}
