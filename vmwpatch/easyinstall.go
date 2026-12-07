// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	easyInstallPatchMinLen     = 53
	easyInstallStatusUnpatched = 0
	easyInstallStatusPatched   = 1
	easyInstallStatusUnknown   = 2
)

// 兜底特征：用于非 PE 裸函数片段测试或未含导出表的场景
var easyInstallAnchor = []byte{
	0x48, 0x63, 0x41, 0x10,
	0x83, 0xf8, 0x37,
	0x77, 0x10,
	0x48, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x89, 0x00,
	0x48, 0x0f, 0xa3, 0xc1,
	0x72,
}

var easyInstallLoopSig = []byte{
	0x48, 0x8b, 0x54, 0xdc, 0x20,
	0x48, 0x8b, 0x0f,
	0xe8,
}

type easyInstallLocation struct {
	patchStart   int
	toLoopOff    int
	retFalseOff  int
	retTrueOff   int
	expectedCode []byte
	status       int
}

func rel8Byte(target, nextIP int) (byte, bool) {
	d := target - nextIP
	if d < -128 || d > 127 {
		return 0, false
	}
	return byte(int8(d)), true
}

// 仅支持无位移基址寄存器寻址的 3 字节 mov reg, [guestReg]（排除 rsp/rbp/r12/r13 特殊编码）
func isSimplePtrDerefMovRcx(b []byte) (byte, bool) {
	if len(b) < 3 || b[0] != 0x48 || b[1] != 0x8b {
		return 0, false
	}
	rm := b[2] & 0x07
	modReg := b[2] & 0xf8
	// mod=00, reg=001 (rcx) => 0x08..0x0f，排除 rm=4(SIB) 与 rm=5(RIP)
	if modReg != 0x08 || rm == 4 || rm == 5 {
		return 0, false
	}
	return rm, true
}

// 生成位置无关补丁：按实际 guestReg 编码 mov rdx, [guestReg]，放行 win2000/winXP/winNet/winVista 并解除 32 位拦截
func buildEasyInstallPatch(slotLen, retTrueRel int, guestRM byte) ([]byte, bool) {
	if slotLen < easyInstallPatchMinLen || guestRM > 7 || guestRM == 4 || guestRM == 5 {
		return nil, false
	}

	jToLoop1, ok1 := rel8Byte(slotLen, 16)
	jLoopBack, ok2 := rel8Byte(8, 24)
	jRetTrueX, ok3 := rel8Byte(retTrueRel, 32)
	jRetTrueV, ok4 := rel8Byte(retTrueRel, 36)
	jRetTrue2, ok5 := rel8Byte(retTrueRel, 40)
	jToLoop2, ok6 := rel8Byte(slotLen, 44)
	jRetTrueE, ok7 := rel8Byte(retTrueRel, 53)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return nil, false
	}

	// mov rdx, [guestReg] => 48 8b (0x10 | guestRM)
	code := make([]byte, slotLen)
	core := []byte{
		0x48, 0x8b, 0x10 | guestRM,   // mov rdx, [guestReg]
		0xb9, 0x77, 0x69, 0x6e, 0x00, // mov ecx, "win\0"
		0x8a, 0x02,                   // L1: mov al, [rdx]
		0x0c, 0x20,                   // or al, 0x20
		0x38, 0xc8,                   // cmp al, cl
		0x75, jToLoop1,               // jne to_loop
		0x48, 0xff, 0xc2,             // inc rdx
		0xc1, 0xe9, 0x08,             // shr ecx, 8
		0x75, jLoopBack,              // jnz L1
		0x8a, 0x02,                   // mov al, [rdx]
		0x0c, 0x20,                   // or al, 0x20
		0x3c, 0x78,                   // cmp al, 'x' (winXP*)
		0x74, jRetTrueX,              // je ret_true
		0x3c, 0x76,                   // cmp al, 'v' (winVista*)
		0x74, jRetTrueV,              // je ret_true
		0x3c, 0x32,                   // cmp al, '2' (win2000*)
		0x74, jRetTrue2,              // je ret_true
		0x3c, 0x6e,                   // cmp al, 'n' (winNet* vs winNT)
		0x75, jToLoop2,               // jne to_loop
		0x8a, 0x42, 0x01,             // mov al, [rdx+1]
		0x0c, 0x20,                   // or al, 0x20
		0x3c, 0x65,                   // cmp al, 'e' (winNe*)
		0x74, jRetTrueE,              // je ret_true
	}
	copy(code, core)
	for i := len(core); i < slotLen; i++ {
		code[i] = 0x90
	}
	return code, true
}

func isOriginalEasyInstallCheck(slot []byte, toLoopOff, retFalseOff int, guestRM byte) bool {
	if len(slot) < easyInstallPatchMinLen {
		return false
	}
	movRcx := []byte{0x48, 0x8b, 0x08 | guestRM}
	if !bytes.HasPrefix(slot, movRcx) {
		return false
	}
	tail := slot[len(slot)-5:]
	if tail[0] != 0x48 || tail[1] != 0x85 || tail[2] != 0xc0 || tail[3] != 0x74 {
		return false
	}
	if toLoopOff+int(int8(tail[4])) != retFalseOff {
		return false
	}
	return bytes.Count(slot, movRcx) == 3 &&
		bytes.Count(slot, []byte{0x48, 0x85, 0xc0}) == 3
}

// 判断两字节是否为常见循环计数清零 xor reg32, reg32（如 xor ebx/esi/edi/ebp/edx/ecx）
func isXorZeroReg32(b []byte) bool {
	if len(b) < 2 || b[0] != 0x33 {
		return false
	}
	return b[1] == 0xdb || b[1] == 0xf6 || b[1] == 0xff || b[1] == 0xed || b[1] == 0xd2 || b[1] == 0xc9 || b[1] == 0xc0
}

// 优先通过 PE 导出表（AutoInstall_IsSupportedGuest + StrUtil_CaselessStartsWith）自适应定位，不依赖固定位掩码与栈偏移
func locateEasyInstallPatchViaPE(contents []byte) (easyInstallLocation, bool) {
	var loc easyInstallLocation

	img, ok := parsePE64(contents)
	if !ok {
		return loc, false
	}

	outerRVA, ok := img.findExportRVA("AutoInstall_IsSupportedGuest")
	if !ok {
		return loc, false
	}
	caselessRVA, ok := img.findExportRVA("StrUtil_CaselessStartsWith")
	if !ok {
		return loc, false
	}

	outerBeg, outerEnd, ok := img.findFuncBounds(outerRVA)
	if !ok {
		outerBeg = outerRVA
		outerEnd = outerRVA + 0x60
	}
	outerOff, ok := img.rvaToOff(outerBeg)
	if !ok {
		return loc, false
	}
	outerLen := int(outerEnd - outerBeg)
	if outerOff+outerLen > len(contents) {
		return loc, false
	}

	// AutoInstall_IsSupportedGuest 中第一条 E8 rel32 调用即 AutoInstall_IsSupportedWindows
	var winFnRVA uint32
	for i := 0; i+5 <= outerLen; i++ {
		if contents[outerOff+i] == 0xe8 {
			disp := int32(binary.LittleEndian.Uint32(contents[outerOff+i+1 : outerOff+i+5]))
			winFnRVA = uint32(int64(outerBeg+uint32(i)) + 5 + int64(disp))
			break
		}
	}
	if winFnRVA == 0 {
		return loc, false
	}

	fnBeg, fnEnd, ok := img.findFuncBounds(winFnRVA)
	if !ok {
		fnBeg = winFnRVA
		fnEnd = winFnRVA + 0x180
	}
	fnOff, ok := img.rvaToOff(fnBeg)
	if !ok {
		return loc, false
	}
	fnLen := int(fnEnd - fnBeg)
	if fnLen < 0x80 || fnOff+fnLen > len(contents) {
		return loc, false
	}

	// 在 AutoInstall_IsSupportedWindows 内定位调用 StrUtil_CaselessStartsWith 的循环体
	callLoopRel := -1
	for i := 0; i+5 <= fnLen; i++ {
		if contents[fnOff+i] == 0xe8 {
			disp := int32(binary.LittleEndian.Uint32(contents[fnOff+i+1 : fnOff+i+5]))
			if uint32(int64(fnBeg+uint32(i))+5+int64(disp)) == caselessRVA {
				callLoopRel = i
				break
			}
		}
	}
	if callLoopRel < 0x40 {
		return loc, false
	}
	callLoopOff := fnOff + callLoopRel

	// 在 call StrUtil_CaselessStartsWith 前 16 字节识别 mov rcx, [guestReg]
	var guestRM byte
	foundReg := false
	for back := 3; back <= 16 && callLoopOff-back >= fnOff; back++ {
		if rm, ok := isSimplePtrDerefMovRcx(contents[callLoopOff-back : callLoopOff-back+3]); ok {
			guestRM = rm
			foundReg = true
			break
		}
	}
	if !foundReg {
		return loc, false
	}

	// call 后应紧跟 test al, al; jne retTrue
	if callLoopOff+9 > fnOff+fnLen {
		return loc, false
	}
	if contents[callLoopOff+5] != 0x84 || contents[callLoopOff+6] != 0xc0 || contents[callLoopOff+7] != 0x75 {
		return loc, false
	}
	retTrueOff := callLoopOff + 9 + int(int8(contents[callLoopOff+8]))
	if retTrueOff <= callLoopOff || retTrueOff+12 > fnOff+fnLen {
		return loc, false
	}
	if !bytes.Contains(contents[retTrueOff:retTrueOff+12], []byte{0xb0, 0x01}) {
		return loc, false
	}

	// 在循环结束处（call 后至 retTrue 之前）找 xor al, al 作为 retFalseOff
	retFalseRel := bytes.Index(contents[callLoopOff+9:retTrueOff], []byte{0x32, 0xc0})
	if retFalseRel < 0 {
		return loc, false
	}
	retFalseOff := callLoopOff + 9 + retFalseRel

	// 在 callLoopOff 往前 32 字节内定位循环计数清零 xor reg32, reg32 作为 toLoopOff
	toLoopOff := -1
	scanStart := callLoopOff - 32
	if scanStart < fnOff {
		scanStart = fnOff
	}
	for p := callLoopOff - 8; p >= scanStart; p-- {
		if isXorZeroReg32(contents[p : p+2]) {
			toLoopOff = p
			break
		}
	}
	if toLoopOff < 0 {
		return loc, false
	}

	// 在 toLoopOff 往前定位补丁起始点 patchStart：同时兼容“已打补丁”与“未打补丁”两种形态
	searchLow := toLoopOff - 96
	if searchLow < fnOff {
		searchLow = fnOff
	}

	// 1. 检查是否已是已打补丁形态（mov rdx, [guestReg]; mov ecx, "win\0"）
	patchedPrefix := []byte{0x48, 0x8b, 0x10 | guestRM, 0xb9, 0x77, 0x69, 0x6e, 0x00}
	if rel := bytes.Index(contents[searchLow:toLoopOff], patchedPrefix); rel >= 0 {
		patchStart := searchLow + rel
		slotLen := toLoopOff - patchStart
		retTrueRel := retTrueOff - patchStart
		expected, ok := buildEasyInstallPatch(slotLen, retTrueRel, guestRM)
		if ok && bytes.Equal(contents[patchStart:toLoopOff], expected) {
			return easyInstallLocation{
				patchStart:   patchStart,
				toLoopOff:    toLoopOff,
				retFalseOff:  retFalseOff,
				retTrueOff:   retTrueOff,
				expectedCode: expected,
				status:       easyInstallStatusPatched,
			}, true
		}
	}

	// 2. 检查是否为未打补丁的原始 32 位拦截形态：以 mov rcx, [guestReg] 开始，以 test rax, rax; je retFalseOff 结束
	movRcx := []byte{0x48, 0x8b, 0x08 | guestRM}
	tailOff := toLoopOff - 5
	if tailOff > searchLow &&
		contents[tailOff] == 0x48 && contents[tailOff+1] == 0x85 &&
		contents[tailOff+2] == 0xc0 && contents[tailOff+3] == 0x74 &&
		toLoopOff+int(int8(contents[tailOff+4])) == retFalseOff {
		// 向前找第 1 次出现的 mov rcx, [guestReg]（共 3 次 strstr 调用）
		var hits []int
		cur := searchLow
		for cur < tailOff {
			r := bytes.Index(contents[cur:tailOff], movRcx)
			if r < 0 {
				break
			}
			hits = append(hits, cur+r)
			cur += r + 3
		}
		if len(hits) >= 3 {
			patchStart := hits[len(hits)-3]
			slotLen := toLoopOff - patchStart
			retTrueRel := retTrueOff - patchStart
			expected, ok := buildEasyInstallPatch(slotLen, retTrueRel, guestRM)
			if ok && isOriginalEasyInstallCheck(contents[patchStart:toLoopOff], toLoopOff, retFalseOff, guestRM) {
				return easyInstallLocation{
					patchStart:   patchStart,
					toLoopOff:    toLoopOff,
					retFalseOff:  retFalseOff,
					retTrueOff:   retTrueOff,
					expectedCode: expected,
					status:       easyInstallStatusUnpatched,
				}, true
			}
		}
	}

	return loc, false
}

func locateEasyInstallPatchFallback(contents []byte) (easyInstallLocation, bool) {
	var loc easyInstallLocation

	idx := bytes.Index(contents, easyInstallAnchor)
	if idx < 0 {
		return loc, false
	}
	if bytes.Index(contents[idx+1:], easyInstallAnchor) >= 0 {
		return loc, false
	}

	patchStart := idx + len(easyInstallAnchor) + 1
	if patchStart+easyInstallPatchMinLen+32 >= len(contents) {
		return loc, false
	}

	jbDisp := int(int8(contents[idx+len(easyInstallAnchor)]))
	retFalseOff := patchStart + jbDisp
	if retFalseOff < patchStart || retFalseOff+2 > len(contents) {
		return loc, false
	}
	if contents[retFalseOff] != 0x32 || contents[retFalseOff+1] != 0xc0 {
		return loc, false
	}

	searchStart := patchStart + easyInstallPatchMinLen
	searchEnd := patchStart + 96
	if searchEnd > retFalseOff {
		searchEnd = retFalseOff
	}
	if searchStart >= searchEnd {
		return loc, false
	}

	xorRel := bytes.Index(contents[searchStart:searchEnd], []byte{0x33, 0xdb})
	if xorRel < 0 {
		return loc, false
	}
	toLoopOff := searchStart + xorRel

	loopSearchEnd := toLoopOff + 32
	if loopSearchEnd > retFalseOff {
		loopSearchEnd = retFalseOff
	}
	loopSigRel := bytes.Index(contents[toLoopOff:loopSearchEnd], easyInstallLoopSig)
	if loopSigRel < 0 {
		return loc, false
	}
	lsOff := toLoopOff + loopSigRel
	if lsOff+17 > len(contents) {
		return loc, false
	}
	if contents[lsOff+13] != 0x84 || contents[lsOff+14] != 0xc0 || contents[lsOff+15] != 0x75 {
		return loc, false
	}

	retTrueOff := lsOff + 17 + int(int8(contents[lsOff+16]))
	if retTrueOff <= retFalseOff || retTrueOff+12 > len(contents) {
		return loc, false
	}
	if !bytes.Contains(contents[retTrueOff:retTrueOff+12], []byte{0xb0, 0x01}) {
		return loc, false
	}

	slotLen := toLoopOff - patchStart
	retTrueRel := retTrueOff - patchStart
	expected, ok := buildEasyInstallPatch(slotLen, retTrueRel, 0x07)
	if !ok {
		return loc, false
	}

	loc = easyInstallLocation{
		patchStart:   patchStart,
		toLoopOff:    toLoopOff,
		retFalseOff:  retFalseOff,
		retTrueOff:   retTrueOff,
		expectedCode: expected,
	}

	slot := contents[patchStart:toLoopOff]
	switch {
	case bytes.Equal(slot, expected):
		loc.status = easyInstallStatusPatched
	case isOriginalEasyInstallCheck(slot, toLoopOff, retFalseOff, 0x07):
		loc.status = easyInstallStatusUnpatched
	default:
		loc.status = easyInstallStatusUnknown
	}
	return loc, true
}

func locateEasyInstallPatch(contents []byte) (easyInstallLocation, bool) {
	if loc, ok := locateEasyInstallPatchViaPE(contents); ok {
		return loc, true
	}
	return locateEasyInstallPatchFallback(contents)
}

func IsEasyInstallPatched(filename string) (int, string, string) {
	contents := loadFile(filename)
	hash256 := sha256File(contents)

	loc, ok := locateEasyInstallPatch(contents)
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

func PatchEasyInstall(filename string) (string, string) {
	contents := loadFile(filename)
	unpatched := sha256File(contents)

	loc, ok := locateEasyInstallPatch(contents)
	if !ok || loc.status != easyInstallStatusUnpatched {
		fmt.Printf("Easy Install patch target not in unpatched state in %s, skipping\n", filename)
		return unpatched, unpatched
	}

	copy(contents[loc.patchStart:loc.toLoopOff], loc.expectedCode)
	fmt.Printf("Easy Install patched @ offset: 0x%08x (%d bytes)\n", loc.patchStart, len(loc.expectedCode))

	patched := sha256File(contents)
	saveFile(filename, contents)
	return unpatched, patched
}
