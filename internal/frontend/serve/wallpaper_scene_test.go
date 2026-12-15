package serve

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"sort"
	"testing"
)

func sceneTestPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 0x20, G: 0x40, B: 0x80, A: 0xff})
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sceneTestJPEG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 0x80, G: 0x40, B: 0x20, A: 0xff})
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sceneHugeJPEG keeps a valid JPEG header but declares an enormous frame.
// Decoding it, rather than reading only its config, would allocate the frame.
func sceneHugeJPEG(t *testing.T, width, height uint16) []byte {
	t.Helper()
	raw := sceneTestJPEG(t)
	for i := 0; i+9 < len(raw); i++ {
		if raw[i] == 0xff && raw[i+1] == 0xc0 {
			binary.BigEndian.PutUint16(raw[i+5:i+7], height)
			binary.BigEndian.PutUint16(raw[i+7:i+9], width)
			return raw
		}
	}
	t.Fatal("JPEG has no SOF0 marker")
	return nil
}

// sceneTestPackage writes the PKG table exactly as Wallpaper Engine does:
// an 8-byte header, the magic, an entry count, then (name length, name,
// data offset, data length) for every file. Offsets are relative to the data
// section that follows the table.
func sceneTestPackage(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var table, data bytes.Buffer
	table.Write([]byte{8, 0, 0, 0})
	table.WriteString("PKGV0024")
	if err := binary.Write(&table, binary.LittleEndian, uint32(len(names))); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := binary.Write(&table, binary.LittleEndian, uint32(len(name))); err != nil {
			t.Fatal(err)
		}
		table.WriteString(name)
		if err := binary.Write(&table, binary.LittleEndian, uint32(data.Len())); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&table, binary.LittleEndian, uint32(len(files[name]))); err != nil {
			t.Fatal(err)
		}
		data.Write(files[name])
	}
	return append(table.Bytes(), data.Bytes()...)
}

func sceneTestFiles(texture []byte) map[string][]byte {
	return map[string][]byte{
		"scene.json":          []byte(`{"general":{"cameraparallax":true,"cameraparallaxamount":0.03},"objects":[{"image":"models/main.json","sound":["sounds/song.mp3"]}]}`),
		"models/main.json":    []byte(`{"material":"materials/main.json"}`),
		"materials/main.json": []byte(`{"passes":[{"textures":["main"]}]}`),
		"materials/main.tex":  texture,
		"sounds/song.mp3":     []byte("ID3-test-audio"),
	}
}
