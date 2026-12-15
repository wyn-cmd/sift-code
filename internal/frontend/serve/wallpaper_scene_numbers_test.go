package serve

import (
	"bytes"
)

func sceneNumbersTEX(img []byte) []byte {
	var b bytes.Buffer
	b.WriteString("TEXV0005")
	b.WriteByte(0)
	b.WriteString("TEXI0001")
	b.WriteByte(0)
	b.Write(img)
	return b.Bytes()
}
