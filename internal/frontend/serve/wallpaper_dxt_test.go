package serve

import (
	"bytes"
	"encoding/binary"
)

func dxtTestTEX(format, width, height int, block []byte) []byte {
	var b bytes.Buffer
	b.WriteString("TEXV0005\x00TEXI0001\x00")
	for _, value := range []uint32{uint32(format), 0, uint32(width), uint32(height), uint32(width), uint32(height), 0} {
		if err := binary.Write(&b, binary.LittleEndian, value); err != nil {
			panic(err)
		}
	}
	b.WriteString("TEXB0004\x00")
	for _, value := range []uint32{1, 1, uint32(width), uint32(height), 0, uint32(len(block)), uint32(len(block))} {
		if err := binary.Write(&b, binary.LittleEndian, value); err != nil {
			panic(err)
		}
	}
	b.Write(block)
	return b.Bytes()
}
