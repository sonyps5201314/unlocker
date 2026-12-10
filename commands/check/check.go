//
// SPDX-FileCopyrightText: © 2014-2026 David Parsons
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"github.com/drdonk/golocker/vmwpatch"
	"os"
)

func waitExit() {
	quiet := os.Getenv("UNLOCK_QUIET")
	if quiet != "1" {
		fmt.Println()
		fmt.Println("\nPress Enter key to continue...")

		_, _ = fmt.Scanln()
	}
}

func main() {
	// Titles
	fmt.Printf("Checker %s for VMware Workstation/Player\n", vmwpatch.VERSION)
	fmt.Println("============================================")
	fmt.Println()

	// Check admin rights
	if !vmwpatch.IsAdmin() {
		fmt.Println("Re-run with admin/root privileges")
		waitExit()
		return
	}

	// Get VMware product details from registry and file system
	v := vmwpatch.VMWInfo()
	if v.ProductVersion != "" {
		fmt.Println("VMware is installed at: ", v.InstallDir)
		fmt.Println("VMware version: ", v.BuildNumber)
	} else {
		fmt.Println("VMware is not installed on this computer")
		waitExit()
		return
	}
	patchFlag, patchStatus, hash256 := vmwpatch.IsSMCPatched(v.PathVMXDefault)
	fmt.Printf("Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)

	patchFlag, patchStatus, hash256 = vmwpatch.IsSMCPatched(v.PathVMXDebug)
	fmt.Printf("Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)

	_, err := os.Stat(v.PathVMXStats)
	if err == nil {
		patchFlag, patchStatus, hash256 = vmwpatch.IsSMCPatched(v.PathVMXStats)
		fmt.Printf("Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)
	}

	patchFlag, patchStatus, hash256 = vmwpatch.IsGOSPatched(v.PathVMwareBase)
	fmt.Printf("Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)

	patchFlag, patchStatus, hash256 = vmwpatch.IsEasyInstallPatched(v.PathVMwareBase)
	fmt.Printf("Easy Install Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)

	if v.PathVMwareCUI != "" {
		if _, err := os.Stat(v.PathVMwareCUI); err == nil {
			patchFlag, patchStatus, hash256 = vmwpatch.IsCUIToolsISOPatched(v.PathVMwareCUI)
			fmt.Printf("Easy Install Tools ISO Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)
		}
	}

	if v.PathStorePwd != "" {
		if _, err := os.Stat(v.PathStorePwd); err == nil {
			patchFlag, patchStatus, hash256 = vmwpatch.IsStorePwdPatched(v.PathStorePwd)
			fmt.Printf("StorePwd Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)
		}
	}

	if v.PathUnattendTxt != "" {
		if _, err := os.Stat(v.PathUnattendTxt); err == nil {
			patchFlag, patchStatus, hash256 = vmwpatch.IsUnattendTxtPatched(v.PathUnattendTxt)
			fmt.Printf("UnattendTxt Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)
		}
	}

	if v.PathUnattendCmd != "" {
		if _, err := os.Stat(v.PathUnattendCmd); err == nil {
			patchFlag, patchStatus, hash256 = vmwpatch.IsUnattendCmdPatched(v.PathUnattendCmd)
			fmt.Printf("UnattendCmd Patch Status: %s (%d)\nSHA256: %s\n", patchStatus, patchFlag, hash256)
		}
	}

	if v.DstISOWinPreVista != "" {
		if ok, sz := vmwpatch.CheckToolsISOStatus(v.DstISOWinPreVista); ok {
			fmt.Printf("winPreVista.iso: Present (%d bytes)\n", sz)
		} else {
			fmt.Printf("winPreVista.iso: Missing (default: %s)\n", vmwpatch.WinPreVistaISOURLYorkWaugh)
		}
	}
	if v.DstISOWinX86 != "" {
		if ok, sz := vmwpatch.CheckToolsISOStatus(v.DstISOWinX86); ok {
			fmt.Printf("windows-x86.iso: Present (%d bytes)\n", sz)
		} else {
			fmt.Printf("windows-x86.iso: Missing (optional, for 32-bit Vista/7/8/10 Tools; default: %s)\n", vmwpatch.WinX86ISOURLYorkWaugh)
		}
	}

	waitExit()
	return
}
