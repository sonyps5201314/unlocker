// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

const (
	cuiPrepareEasyInstallExport = "?PrepareEasyInstall@VMCreator@cui@@QEAA_N_NPEAVstring@utf@@@Z"
	cuiCStrSymbol               = "?c_str@string@utf@@QEBAPEBDXZ"
	cuiPatchPart1Len            = 29
	cuiPatchPart2Len            = 27
)

type cuiToolsISOLocation struct {
	patchStartOff int
	leaX86Off     int
	expectedSlot  []byte
	status        int
}

func putRel32(buf []byte, off int, targetRVA, nextRVA uint32) {
	disp := int32(int64(targetRVA) - int64(nextRVA))
	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(disp))
}

// 解析 cmp byte ptr [reg+disp32], 0（8字节含REX或7字节无REX），提取对应 mov rcx, reg 的 3 字节编码
func parseCmpIs64Byte(code []byte) (cmpBytes []byte, movRcxReg []byte, ok bool) {
	if len(code) >= 8 && code[0] == 0x41 && code[1] == 0x80 && (code[2]&0xf8) == 0xb8 && code[7] == 0x00 {
		// REX.B=1 => r8..r15，ModRM=10 111 rm (disp32)
		rm := code[2] & 0x07
		if rm == 4 { // r12 含 SIB，需另行处理
			return nil, nil, false
		}
		// mov rcx, r8..r15 => 4c 89 (0xc1 | rm<<3) 或 49 8b (0xc8 | rm)
		return append([]byte(nil), code[:8]...), []byte{0x49, 0x8b, 0xc8 | rm}, true
	}
	if len(code) >= 7 && code[0] == 0x80 && (code[1]&0xf8) == 0xb8 && code[6] == 0x00 {
		// rbx/rsi/rdi/rbp 等低 8 寄存器
		rm := code[1] & 0x07
		if rm == 4 {
			return nil, nil, false
		}
		return append([]byte(nil), code[:7]...), []byte{0x48, 0x8b, 0xc8 | rm}, true
	}
	return nil, nil, false
}

// 生成两段式纯 state-8 补丁，避开原函数中间临时 utf::string 析构的 EH4 状态区间：
//   - Pre-Vista (Win2000/XP/2003 32/64位) -> 替换为 winPreVista.iso
//   - 32位 Vista/7/8/10                    -> 落入原位 lea rdx, "windows-x86.iso"
//   - 64位 Vista/7/8/10/Server             -> 跳过替换，保留 windows.iso
func buildCUIToolsISOPatch(
	checkStartRVA uint32,
	leaX86RVA uint32,
	skipRVA uint32,
	iatCStrRVA uint32,
	thunkGetOSIDRVA uint32,
	thunkIsVistaRVA uint32,
	strPreVistaRVA uint32,
	cmpIs64Bytes []byte,
	movRcxGuest []byte,
) ([]byte, bool) {
	part2Len := 2 + 2 + 7 + 2 + len(cmpIs64Bytes) + 6
	slotLen := int(leaX86RVA - checkStartRVA)
	if slotLen < cuiPatchPart1Len+part2Len || len(movRcxGuest) != 3 {
		return nil, false
	}

	part2RVA := leaX86RVA - uint32(part2Len)
	afterLeaX86RVA := leaX86RVA + 7

	slot := make([]byte, slotLen)
	for i := range slot {
		slot[i] = 0x90
	}

	// 前段（29字节）：位于原检查块起点（干净 EH4 状态）
	p := 0
	copy(slot[p:], movRcxGuest) // mov rcx, guestReg
	p += 3
	slot[p], slot[p+1] = 0xff, 0x15 // call [rip + iatCStr]
	putRel32(slot, p+2, iatCStrRVA, checkStartRVA+uint32(p+6))
	p += 6
	slot[p], slot[p+1], slot[p+2] = 0x48, 0x8b, 0xc8 // mov rcx, rax
	p += 3
	slot[p] = 0xe8 // call thunk_GuestOS_GetOSIDByName
	putRel32(slot, p+1, thunkGetOSIDRVA, checkStartRVA+uint32(p+5))
	p += 5
	slot[p], slot[p+1] = 0x8b, 0xc8 // mov ecx, eax
	p += 2
	slot[p] = 0xe8 // call thunk_GuestOS_IsWinVistaOrHigher
	putRel32(slot, p+1, thunkIsVistaRVA, checkStartRVA+uint32(p+5))
	p += 5
	slot[p] = 0xe9 // jmp part2RVA
	putRel32(slot, p+1, part2RVA, checkStartRVA+uint32(p+5))
	p += 5
	if p != cuiPatchPart1Len {
		return nil, false
	}

	// 后段（紧邻 lea rdx, "windows-x86.iso" 之前，同样位于干净 EH4 状态）
	q := slotLen - part2Len
	slot[q], slot[q+1] = 0x84, 0xc0 // test al, al
	q += 2
	slot[q], slot[q+1] = 0x75, 0x09 // jne +9 (跳过 lea + jmp2 进入 is64Bit 检查)
	q += 2
	slot[q], slot[q+1], slot[q+2] = 0x48, 0x8d, 0x15 // lea rdx, [rip + "winPreVista.iso"]
	putRel32(slot, q+3, strPreVistaRVA, checkStartRVA+uint32(q+7))
	q += 7
	jmpToAfterNext := checkStartRVA + uint32(q+2)
	jmpAfterDelta, ok := rel8Byte(int(afterLeaX86RVA), int(jmpToAfterNext))
	if !ok {
		return nil, false
	}
	slot[q], slot[q+1] = 0xeb, jmpAfterDelta // jmp afterLeaX86RVA (跳过原 lea windows-x86.iso)
	q += 2
	copy(slot[q:], cmpIs64Bytes) // cmp byte ptr [guestReg+is64Off], 0
	q += len(cmpIs64Bytes)
	slot[q], slot[q+1] = 0x0f, 0x85 // jne skipRVA (64位 Vista+ 保留 windows.iso)
	putRel32(slot, q+2, skipRVA, checkStartRVA+uint32(q+6))
	q += 6
	if q != slotLen {
		return nil, false
	}

	return slot, true
}

func locateCUIToolsISOPatch(contents []byte) (cuiToolsISOLocation, bool) {
	var loc cuiToolsISOLocation

	img, ok := parsePE64(contents)
	if !ok {
		return loc, false
	}

	fnRVA, ok := img.findExportRVA(cuiPrepareEasyInstallExport)
	if !ok {
		return loc, false
	}
	fnBeg, fnEnd, ok := img.findFuncBounds(fnRVA)
	if !ok {
		fnBeg = fnRVA
		fnEnd = fnRVA + 0x1500
	}
	fnOff, ok := img.rvaToOff(fnBeg)
	if !ok {
		return loc, false
	}
	fnLen := int(fnEnd - fnBeg)
	if fnOff+fnLen > len(contents) {
		return loc, false
	}

	strX86RVA, ok1 := img.findCStringRVA("windows-x86.iso")
	strWinRVA, ok2 := img.findCStringRVA("windows.iso")
	strPreVistaRVA, ok3 := img.findCStringRVA("winPreVista.iso")
	strWinXPRVA, ok4 := img.findCStringRVA("winxp")
	strWinNetRVA, ok5 := img.findCStringRVA("winnet")
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return loc, false
	}

	iatCStrRVA, ok1 := img.findImportIATRVA("vmwarestring.dll", cuiCStrSymbol)
	thunkGetOSIDRVA, ok2 := img.findImportThunkRVA("vmwarebase.dll", "GuestOS_GetOSIDByName")
	thunkIsVistaRVA, ok3 := img.findImportThunkRVA("vmwarebase.dll", "GuestOS_IsWinVistaOrHigher")
	if !(ok1 && ok2 && ok3) {
		return loc, false
	}

	// 在 PrepareEasyInstall 内定位 lea rdx, ["windows-x86.iso"]
	leaX86Off := -1
	var leaX86RVA uint32
	for i := 0; i+7 <= fnLen; i++ {
		o := fnOff + i
		if contents[o] == 0x48 && contents[o+1] == 0x8d && contents[o+2] == 0x15 {
			disp := int32(binary.LittleEndian.Uint32(contents[o+3 : o+7]))
			curRVA := fnBeg + uint32(i)
			if uint32(int64(curRVA)+7+int64(disp)) == strX86RVA {
				leaX86Off = o
				leaX86RVA = curRVA
				break
			}
		}
	}
	if leaX86Off < fnOff+0x40 {
		return loc, false
	}

	// 确认紧随其后 48 字节内引用了 "windows.iso"
	foundWinIso := false
	for off := leaX86Off + 7; off+7 <= leaX86Off+56 && off+7 <= fnOff+fnLen; off++ {
		if contents[off] == 0x48 && contents[off+1] == 0x8d && contents[off+2] == 0x15 {
			disp := int32(binary.LittleEndian.Uint32(contents[off+3 : off+7]))
			curRVA := fnBeg + uint32(off-fnOff)
			if uint32(int64(curRVA)+7+int64(disp)) == strWinRVA {
				foundWinIso = true
				break
			}
		}
	}
	if !foundWinIso {
		return loc, false
	}

	// 紧邻 leaX86Off 之前必须是 6 字节条件跳转（未打补丁 0f 84，已打补丁 0f 85）
	jccOff := leaX86Off - 6
	if contents[jccOff] != 0x0f || (contents[jccOff+1] != 0x84 && contents[jccOff+1] != 0x85) {
		return loc, false
	}
	skipDisp := int32(binary.LittleEndian.Uint32(contents[jccOff+2 : jccOff+6]))
	skipRVA := uint32(int64(leaX86RVA) + int64(skipDisp))
	if skipRVA <= leaX86RVA || skipRVA >= fnEnd {
		return loc, false
	}

	// 情况 1：检查是否已打补丁（0f 85 且前接 cmpIs64 + lea winPreVista.iso）
	if contents[jccOff+1] == 0x85 {
		for _, cmpLen := range []int{8, 7} {
			cmpOff := jccOff - cmpLen
			if cmpOff < fnOff+64 {
				continue
			}
			cmpBytes, movRcxGuest, ok := parseCmpIs64Byte(contents[cmpOff : cmpOff+cmpLen])
			if !ok {
				continue
			}
			part2Len := 2 + 2 + 7 + 2 + cmpLen + 6
			part2Off := leaX86Off - part2Len
			part2RVA := leaX86RVA - uint32(part2Len)
			// 向前在 256 字节内找跳向 part2RVA 的 e9 rel32，确定 checkStartOff
			low := part2Off - 256
			if low < fnOff {
				low = fnOff
			}
			for p := part2Off - 5; p >= low; p-- {
				if contents[p] == 0xe9 {
					d := int32(binary.LittleEndian.Uint32(contents[p+1 : p+5]))
					curRVA := fnBeg + uint32(p-fnOff)
					if uint32(int64(curRVA)+5+int64(d)) == part2RVA {
						checkStartOff := p - (cuiPatchPart1Len - 5)
						if checkStartOff < fnOff {
							continue
						}
						checkStartRVA := fnBeg + uint32(checkStartOff-fnOff)
						expected, ok := buildCUIToolsISOPatch(
							checkStartRVA, leaX86RVA, skipRVA,
							iatCStrRVA, thunkGetOSIDRVA, thunkIsVistaRVA,
							strPreVistaRVA, cmpBytes, movRcxGuest,
						)
						if ok && bytes.Equal(contents[checkStartOff:leaX86Off], expected) {
							return cuiToolsISOLocation{
								patchStartOff: checkStartOff,
								leaX86Off:     leaX86Off,
								expectedSlot:  expected,
								status:        easyInstallStatusPatched,
							}, true
						}
					}
				}
			}
		}
		return loc, false
	}

	// 情况 2：未打补丁（0f 84），在 leaX86Off 往前 240 字节内找 "winxp"、"winnet" 与首条 cmp byte ptr [guestReg+disp], 0
	low := leaX86Off - 240
	if low < fnOff {
		low = fnOff
	}
	winXPOff := -1
	winNetOff := -1
	for off := low; off+7 <= jccOff; off++ {
		if contents[off] == 0x48 && contents[off+1] == 0x8d && contents[off+2] == 0x15 {
			disp := int32(binary.LittleEndian.Uint32(contents[off+3 : off+7]))
			curRVA := fnBeg + uint32(off-fnOff)
			target := uint32(int64(curRVA) + 7 + int64(disp))
			if target == strWinXPRVA && winXPOff < 0 {
				winXPOff = off
			} else if target == strWinNetRVA && winNetOff < 0 {
				winNetOff = off
			}
		}
	}
	if winXPOff < 0 || winNetOff < 0 || winXPOff >= winNetOff {
		return loc, false
	}

	// 紧邻 lea rdx, ["winxp"] 之前是 cmp byte ptr [guestReg+disp], 0; jne rel8
	for _, cmpLen := range []int{8, 7} {
		checkStartOff := winXPOff - cmpLen - 2
		if checkStartOff < fnOff {
			continue
		}
		if contents[checkStartOff+cmpLen] != 0x75 {
			continue
		}
		cmpBytes, movRcxGuest, ok := parseCmpIs64Byte(contents[checkStartOff : checkStartOff+cmpLen])
		if !ok {
			continue
		}
		checkStartRVA := fnBeg + uint32(checkStartOff-fnOff)
		expected, ok := buildCUIToolsISOPatch(
			checkStartRVA, leaX86RVA, skipRVA,
			iatCStrRVA, thunkGetOSIDRVA, thunkIsVistaRVA,
			strPreVistaRVA, cmpBytes, movRcxGuest,
		)
		if !ok {
			return loc, false
		}
		return cuiToolsISOLocation{
			patchStartOff: checkStartOff,
			leaX86Off:     leaX86Off,
			expectedSlot:  expected,
			status:        easyInstallStatusUnpatched,
		}, true
	}

	return loc, false
}

func IsCUIToolsISOPatched(filename string) (int, string, string) {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return easyInstallStatusUnknown, "NotFound", ""
	}
	hash256 := sha256File(contents)

	loc, ok := locateCUIToolsISOPatch(contents)
	if !ok {
		return easyInstallStatusUnknown, "Unknown", hash256
	}
	switch loc.status {
	case easyInstallStatusUnpatched:
		return easyInstallStatusUnpatched, "Unpatched", hash256
	case easyInstallStatusPatched:
		return easyInstallStatusPatched, "Patched", hash256
	default:
		return easyInstallStatusUnknown, "Unknown", hash256
	}
}

func PatchCUIToolsISO(filename string) (string, string) {
	contents := loadFile(filename)
	unpatched := sha256File(contents)

	loc, ok := locateCUIToolsISOPatch(contents)
	if !ok || loc.status != easyInstallStatusUnpatched {
		fmt.Printf("Easy Install Tools ISO patch target not in unpatched state in %s, skipping\n", filename)
		return unpatched, unpatched
	}

	copy(contents[loc.patchStartOff:loc.leaX86Off], loc.expectedSlot)
	fmt.Printf("Easy Install Tools ISO patched @ offset: 0x%08x (%d bytes)\n", loc.patchStartOff, len(loc.expectedSlot))

	patched := sha256File(contents)
	saveFile(filename, contents)
	return unpatched, patched
}
