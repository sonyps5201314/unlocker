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
	fmt.Printf("Unlocker %s for VMware Workstation/Player\n", vmwpatch.VERSION)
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

	// Check no VMs running
	if vmwpatch.IsRunning(v) {
		fmt.Println("Aborting patching!")
		waitExit()
		return
	}

	// Stop all VMW services and tasks on Windows
	vmwpatch.VMWStop(v)

	fmt.Println()
	fmt.Println("Installing unlock patches")

	patchSmc := make(chan *vmwpatch.PatchOperation)
	patchGos := make(chan *vmwpatch.PatchOperation)
	done := make(chan int)
	go func() {
		for {
			select {
			case smc := <-patchSmc:
				p, _, _ := vmwpatch.IsSMCPatched(smc.FileToPatch)
				if p == 0 {
					fmt.Println("Patching", smc.FileToPatch)
					backupSuccessful := smc.Backup()
					if !backupSuccessful {
						fmt.Println(smc.BackupLocation, "already exists, skipping backup, still patching")
					}
					unpatched, patched := vmwpatch.PatchSMC(smc.FileToPatch)
					vmwpatch.WriteHashes(smc.BackupLocation, unpatched, patched)
					fmt.Println()
				} else {
					fmt.Println(smc.FileToPatch, "already patched, skipping")
				}
			case gos := <-patchGos:
				gosFlag, _, _ := vmwpatch.IsGOSPatched(gos.FileToPatch)
				eiFlag, eiStatus, _ := vmwpatch.IsEasyInstallPatched(gos.FileToPatch)
				if gosFlag != 0 && eiFlag != 0 {
					fmt.Printf("%s already patched, skipping (Easy Install: %s)\n", gos.FileToPatch, eiStatus)
				} else {
					fmt.Println("Patching", gos.FileToPatch)
					backupSuccessful := gos.Backup()
					if !backupSuccessful {
						fmt.Println(gos.BackupLocation, "already exists, skipping backup, still patching")
					}
					var unpatched, patched string
					if gosFlag == 0 {
						unpatched, patched = vmwpatch.PatchGOS(gos.FileToPatch)
					} else {
						fmt.Println(gos.FileToPatch, "GOS table already patched, skipping")
					}
					if eiFlag == 0 {
						eiUnpatched, eiPatched := vmwpatch.PatchEasyInstall(gos.FileToPatch)
						if unpatched == "" {
							unpatched = eiUnpatched
						}
						patched = eiPatched
					} else {
						fmt.Printf("%s Easy Install status: %s, skipping\n", gos.FileToPatch, eiStatus)
					}
					if patched != "" {
						vmwpatch.WriteHashes(gos.BackupLocation, unpatched, patched)
					}
					fmt.Println()
				}
				if v.PathVMwareCUI != "" {
					cuiFlag, cuiStatus, _ := vmwpatch.IsCUIToolsISOPatched(v.PathVMwareCUI)
					switch cuiFlag {
					case 0:
						fmt.Println("Patching", v.PathVMwareCUI)
						cuiOp := &vmwpatch.PatchOperation{FileToPatch: v.PathVMwareCUI, BackupLocation: v.BackVMwareCUI}
						if !cuiOp.Backup() {
							fmt.Println(cuiOp.BackupLocation, "already exists, skipping backup, still patching")
						}
						unpatched, patched := vmwpatch.PatchCUIToolsISO(v.PathVMwareCUI)
						vmwpatch.WriteHashes(cuiOp.BackupLocation, unpatched, patched)
						fmt.Println()
					case 1:
						fmt.Println(v.PathVMwareCUI, "already patched, skipping")
					default:
						if cuiStatus != "NotFound" {
							fmt.Printf("%s Easy Install Tools ISO status: %s, skipping\n", v.PathVMwareCUI, cuiStatus)
						}
					}
				}
				if v.PathStorePwd != "" {
					spFlag, spStatus, _ := vmwpatch.IsStorePwdPatched(v.PathStorePwd)
					switch spFlag {
					case 0:
						fmt.Println("Patching", v.PathStorePwd)
						spOp := &vmwpatch.PatchOperation{FileToPatch: v.PathStorePwd, BackupLocation: v.BackStorePwd}
						if !spOp.Backup() {
							fmt.Println(spOp.BackupLocation, "already exists, skipping backup, still patching")
						}
						unpatched, patched := vmwpatch.PatchStorePwd(v.PathStorePwd)
						vmwpatch.WriteHashes(spOp.BackupLocation, unpatched, patched)
						fmt.Println()
					case 1:
						fmt.Println(v.PathStorePwd, "already patched, skipping")
					default:
						if spStatus != "NotFound" {
							fmt.Printf("%s status: %s, skipping\n", v.PathStorePwd, spStatus)
						}
					}
				}
				if v.PathUnattendTxt != "" {
					utFlag, utStatus, _ := vmwpatch.IsUnattendTxtPatched(v.PathUnattendTxt)
					switch utFlag {
					case 0:
						fmt.Println("Patching", v.PathUnattendTxt)
						utOp := &vmwpatch.PatchOperation{FileToPatch: v.PathUnattendTxt, BackupLocation: v.BackUnattendTxt}
						if !utOp.Backup() {
							fmt.Println(utOp.BackupLocation, "already exists, skipping backup, still patching")
						}
						unpatched, patched := vmwpatch.PatchUnattendTxt(v.PathUnattendTxt)
						vmwpatch.WriteHashes(utOp.BackupLocation, unpatched, patched)
						fmt.Println()
					case 1:
						fmt.Println(v.PathUnattendTxt, "already patched, skipping")
					default:
						if utStatus != "NotFound" {
							fmt.Printf("%s status: %s, skipping\n", v.PathUnattendTxt, utStatus)
						}
					}
				}
				if v.PathUnattendCmd != "" {
					ucFlag, ucStatus, _ := vmwpatch.IsUnattendCmdPatched(v.PathUnattendCmd)
					switch ucFlag {
					case 0:
						fmt.Println("Patching", v.PathUnattendCmd)
						ucOp := &vmwpatch.PatchOperation{FileToPatch: v.PathUnattendCmd, BackupLocation: v.BackUnattendCmd}
						if !ucOp.Backup() {
							fmt.Println(ucOp.BackupLocation, "already exists, skipping backup, still patching")
						}
						unpatched, patched := vmwpatch.PatchUnattendCmd(v.PathUnattendCmd)
						vmwpatch.WriteHashes(ucOp.BackupLocation, unpatched, patched)
						fmt.Println()
					case 1:
						fmt.Println(v.PathUnattendCmd, "already patched, skipping")
					default:
						if ucStatus != "NotFound" {
							fmt.Printf("%s status: %s, skipping\n", v.PathUnattendCmd, ucStatus)
						}
					}
				}
			case <-done:
				fmt.Println("Patching Complete!")
				return
			}
		}
	}()

	// Patch files
	fmt.Println("Patching...")
	v.PatchFiles(patchGos, patchSmc, done)

	// Copy ISOs
	fmt.Println()
	fmt.Println("Copying VMware Tools...")
	_, err := vmwpatch.CopyFile(v.SrcISOMacOSX, v.DstISOMacOSX)
	if err != nil {
		fmt.Println("Error copying darwinPre15.iso")
	}
	_, err = vmwpatch.CopyFile(v.SrcISOmacOS, v.DstISOmacOS)
	if err != nil {
		fmt.Println("Error copying darwin.iso")
	}
	_ = vmwpatch.EnsureWinPreVistaISO(v.SrcISOWinPreVista, v.DstISOWinPreVista)
	_ = vmwpatch.EnsureWinX86ISO(v.SrcISOWinX86, v.DstISOWinX86)

	// Start all VMW services and tasks on Windows
	vmwpatch.VMWStart(v)

	waitExit()
	return
}
