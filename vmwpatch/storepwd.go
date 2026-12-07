// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
)

//go:embed assets/storePwd.exe
var compatStorePwd32 []byte

const (
	peMachineI386  = 0x014c
	peMachineAMD64 = 0x8664
)

func parsePEArchAndSubsys(data []byte) (machine uint16, subsysMaj uint16, subsysMin uint16, ok bool) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return 0, 0, 0, false
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff < 0 || peOff+24+52 > len(data) {
		return 0, 0, 0, false
	}
	if !bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
		return 0, 0, 0, false
	}
	machine = binary.LittleEndian.Uint16(data[peOff+4 : peOff+6])
	subsysMaj = binary.LittleEndian.Uint16(data[peOff+24+48 : peOff+24+50])
	subsysMin = binary.LittleEndian.Uint16(data[peOff+24+50 : peOff+24+52])
	return machine, subsysMaj, subsysMin, true
}

func IsStorePwdPatched(filename string) (int, string, string) {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return 2, "NotFound", ""
	}
	hash256 := sha256File(contents)

	if bytes.Equal(contents, compatStorePwd32) {
		return 1, "Patched", hash256
	}

	machine, subsysMaj, subsysMin, ok := parsePEArchAndSubsys(contents)
	if !ok {
		return 2, "Unknown", hash256
	}

	// 已是 32 位且子系统版本 <= 5.0（兼容 Win2000+）视为已兼容
	if machine == peMachineI386 && (subsysMaj < 5 || (subsysMaj == 5 && subsysMin == 0)) {
		return 1, "Patched", hash256
	}
	if machine == peMachineAMD64 || machine == peMachineI386 {
		return 0, "Unpatched", hash256
	}
	return 2, "Unknown", hash256
}

func PatchStorePwd(filename string) (string, string) {
	contents := loadFile(filename)
	unpatched := sha256File(contents)

	fi, statErr := os.Stat(filename)
	if statErr == nil {
		_ = os.Chmod(filename, 0644)
	}

	if err := os.WriteFile(filename, compatStorePwd32, 0644); err != nil {
		panic(err)
	}
	if statErr == nil {
		_ = os.Chmod(filename, fi.Mode())
	}

	patched := sha256File(compatStorePwd32)
	fmt.Printf("Replaced %s with 32-bit Win2000+ compatible storePwd.exe (%d bytes)\n", filename, len(compatStorePwd32))
	return unpatched, patched
}
