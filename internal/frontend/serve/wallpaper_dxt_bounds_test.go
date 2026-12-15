package serve

import (
	"bytes"
	"encoding/binary"
)

func dxtSizedTEX(format, texW, texH, imgW, imgH int, block []byte) []byte {
	var b bytes.Buffer
	b.WriteString("TEXV0005")
	b.WriteByte(0)
	b.WriteString("TEXI0001")
	b.WriteByte(0)
	for _, value := range []uint32{uint32(format), 0, uint32(texW), uint32(texH), uint32(imgW), uint32(imgH), 0} {
		if err := binary.Write(&b, binary.LittleEndian, value); err != nil {
			panic(err)
		}
	}
	b.WriteString("TEXB0004")
	b.WriteByte(0)
	for _, value := range []uint32{1, 1, uint32(texW), uint32(texH), 0, uint32(len(block)), uint32(len(block))} {
		if err := binary.Write(&b, binary.LittleEndian, value); err != nil {
			panic(err)
		}
	}
	b.Write(block)
	return b.Bytes()
}
