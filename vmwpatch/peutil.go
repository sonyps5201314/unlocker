// SPDX-License-Identifier: MIT

package vmwpatch

import (
	"bytes"
	"encoding/binary"
	"strings"
)

type peSection struct {
	name    string
	virtVA  uint32
	virtSz  uint32
	rawPtr  uint32
	rawSz   uint32
}

type pe64Image struct {
	data       []byte
	sections   []peSection
	exportRVA  uint32
	importRVA  uint32
	exceptRVA  uint32
	exceptSize uint32
}

func parsePE64(data []byte) (*pe64Image, bool) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, false
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff < 0 || peOff+24+240 > len(data) {
		return nil, false
	}
	if !bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
		return nil, false
	}
	machine := binary.LittleEndian.Uint16(data[peOff+4 : peOff+6])
	nSec := int(binary.LittleEndian.Uint16(data[peOff+6 : peOff+8]))
	optSz := int(binary.LittleEndian.Uint16(data[peOff+20 : peOff+22]))
	magic := binary.LittleEndian.Uint16(data[peOff+24 : peOff+26])
	if machine != peMachineAMD64 || magic != 0x20b || optSz < 144 {
		return nil, false
	}

	secOff := peOff + 24 + optSz
	if secOff+nSec*40 > len(data) {
		return nil, false
	}

	img := &pe64Image{
		data:       data,
		sections:   make([]peSection, 0, nSec),
		exportRVA:  binary.LittleEndian.Uint32(data[peOff+24+112 : peOff+24+116]),
		importRVA:  binary.LittleEndian.Uint32(data[peOff+24+120 : peOff+24+124]),
		exceptRVA:  binary.LittleEndian.Uint32(data[peOff+24+136 : peOff+24+140]),
		exceptSize: binary.LittleEndian.Uint32(data[peOff+24+140 : peOff+24+144]),
	}
	for i := 0; i < nSec; i++ {
		o := secOff + i*40
		name := string(bytes.TrimRight(data[o:o+8], "\x00"))
		vsz := binary.LittleEndian.Uint32(data[o+8 : o+12])
		vva := binary.LittleEndian.Uint32(data[o+12 : o+16])
		rsz := binary.LittleEndian.Uint32(data[o+16 : o+20])
		rptr := binary.LittleEndian.Uint32(data[o+20 : o+24])
		img.sections = append(img.sections, peSection{
			name:   name,
			virtVA: vva,
			virtSz: vsz,
			rawPtr: rptr,
			rawSz:  rsz,
		})
	}
	return img, true
}

func (img *pe64Image) rvaToOff(rva uint32) (int, bool) {
	for _, s := range img.sections {
		span := s.virtSz
		if s.rawSz > span {
			span = s.rawSz
		}
		if rva >= s.virtVA && rva < s.virtVA+span {
			delta := rva - s.virtVA
			if delta >= s.rawSz {
				return 0, false
			}
			off := int(s.rawPtr + delta)
			if off < 0 || off >= len(img.data) {
				return 0, false
			}
			return off, true
		}
	}
	return 0, false
}

func (img *pe64Image) offToRVA(off int) (uint32, bool) {
	uoff := uint32(off)
	for _, s := range img.sections {
		if uoff >= s.rawPtr && uoff < s.rawPtr+s.rawSz {
			return s.virtVA + (uoff - s.rawPtr), true
		}
	}
	return 0, false
}

func (img *pe64Image) textSection() (peSection, bool) {
	for _, s := range img.sections {
		if s.name == ".text" {
			return s, true
		}
	}
	return peSection{}, false
}

func (img *pe64Image) readCStr(rva uint32) (string, bool) {
	off, ok := img.rvaToOff(rva)
	if !ok {
		return "", false
	}
	end := bytes.IndexByte(img.data[off:], 0)
	if end < 0 {
		return "", false
	}
	return string(img.data[off : off+end]), true
}

func (img *pe64Image) findExportRVA(name string) (uint32, bool) {
	if img.exportRVA == 0 {
		return 0, false
	}
	eo, ok := img.rvaToOff(img.exportRVA)
	if !ok || eo+40 > len(img.data) {
		return 0, false
	}
	nNames := int(binary.LittleEndian.Uint32(img.data[eo+24 : eo+28]))
	addrFuncs := binary.LittleEndian.Uint32(img.data[eo+28 : eo+32])
	addrNames := binary.LittleEndian.Uint32(img.data[eo+32 : eo+36])
	addrOrds := binary.LittleEndian.Uint32(img.data[eo+36 : eo+40])

	fo, ok1 := img.rvaToOff(addrFuncs)
	no, ok2 := img.rvaToOff(addrNames)
	oo, ok3 := img.rvaToOff(addrOrds)
	if !(ok1 && ok2 && ok3) {
		return 0, false
	}

	// 导出名称表按 ASCII 字典序排列，直接二分查找避免线性扫描
	lo, hi := 0, nNames-1
	for lo <= hi {
		mid := (lo + hi) >> 1
		if no+mid*4+4 > len(img.data) {
			return 0, false
		}
		nrva := binary.LittleEndian.Uint32(img.data[no+mid*4 : no+mid*4+4])
		cur, ok := img.readCStr(nrva)
		if !ok {
			return 0, false
		}
		if cur == name {
			if oo+mid*2+2 > len(img.data) {
				return 0, false
			}
			ord := int(binary.LittleEndian.Uint16(img.data[oo+mid*2 : oo+mid*2+2]))
			if fo+ord*4+4 > len(img.data) {
				return 0, false
			}
			return binary.LittleEndian.Uint32(img.data[fo+ord*4 : fo+ord*4+4]), true
		}
		if cur < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0, false
}

func (img *pe64Image) findFuncBounds(rva uint32) (uint32, uint32, bool) {
	if img.exceptRVA == 0 || img.exceptSize < 12 {
		return 0, 0, false
	}
	po, ok := img.rvaToOff(img.exceptRVA)
	if !ok || po+int(img.exceptSize) > len(img.data) {
		return 0, 0, false
	}
	n := int(img.exceptSize) / 12
	lo, hi := 0, n-1
	for lo <= hi {
		mid := (lo + hi) >> 1
		o := po + mid*12
		beg := binary.LittleEndian.Uint32(img.data[o : o+4])
		end := binary.LittleEndian.Uint32(img.data[o+4 : o+8])
		if rva >= beg && rva < end {
			return beg, end, true
		}
		if rva < beg {
			hi = mid - 1
		} else {
			lo = mid + 1
		}
	}
	return 0, 0, false
}

func (img *pe64Image) findImportIATRVA(dllName, funcName string) (uint32, bool) {
	if img.importRVA == 0 {
		return 0, false
	}
	ioff, ok := img.rvaToOff(img.importRVA)
	if !ok {
		return 0, false
	}
	for ioff+20 <= len(img.data) {
		ilt := binary.LittleEndian.Uint32(img.data[ioff : ioff+4])
		nameRVA := binary.LittleEndian.Uint32(img.data[ioff+12 : ioff+16])
		ft := binary.LittleEndian.Uint32(img.data[ioff+16 : ioff+20])
		if nameRVA == 0 {
			break
		}
		dn, ok := img.readCStr(nameRVA)
		if ok && strings.EqualFold(dn, dllName) {
			tableRVA := ilt
			if tableRVA == 0 {
				tableRVA = ft
			}
			toff, ok := img.rvaToOff(tableRVA)
			if !ok {
				return 0, false
			}
			for idx := 0; toff+idx*8+8 <= len(img.data); idx++ {
				val := binary.LittleEndian.Uint64(img.data[toff+idx*8 : toff+idx*8+8])
				if val == 0 {
					break
				}
				if val&(1<<63) != 0 {
					continue
				}
				fn, ok := img.readCStr(uint32(val) + 2)
				if ok && fn == funcName {
					return ft + uint32(idx*8), true
				}
			}
		}
		ioff += 20
	}
	return 0, false
}

func (img *pe64Image) findImportThunkRVA(dllName, funcName string) (uint32, bool) {
	iatRVA, ok := img.findImportIATRVA(dllName, funcName)
	if !ok {
		return 0, false
	}
	text, ok := img.textSection()
	if !ok {
		return 0, false
	}
	start := int(text.rawPtr)
	end := start + int(text.rawSz)
	if end > len(img.data) {
		end = len(img.data)
	}
	for pos := start; pos+6 <= end; pos++ {
		if img.data[pos] == 0xff && img.data[pos+1] == 0x25 {
			disp := int32(binary.LittleEndian.Uint32(img.data[pos+2 : pos+6]))
			curRVA := text.virtVA + uint32(pos-start)
			if uint32(int64(curRVA)+6+int64(disp)) == iatRVA {
				return curRVA, true
			}
		}
	}
	return 0, false
}

// 查找位于非代码节中的 NUL 结尾精确字符串（优先匹配独立字符串避免命中的子串尾部）
func (img *pe64Image) findCStringRVA(s string) (uint32, bool) {
	needle := append([]byte(s), 0)
	var fallback uint32
	hasFallback := false

	for _, sec := range img.sections {
		if sec.name == ".text" {
			continue
		}
		start := int(sec.rawPtr)
		end := start + int(sec.rawSz)
		if end > len(img.data) {
			end = len(img.data)
		}
		cur := start
		for cur < end {
			rel := bytes.Index(img.data[cur:end], needle)
			if rel < 0 {
				break
			}
			pos := cur + rel
			rva := sec.virtVA + uint32(pos-start)
			if pos == start || img.data[pos-1] == 0 {
				return rva, true
			}
			if !hasFallback {
				fallback = rva
				hasFallback = true
			}
			cur = pos + 1
		}
	}
	return fallback, hasFallback
}
