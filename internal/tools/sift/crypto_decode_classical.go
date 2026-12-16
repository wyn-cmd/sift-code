package sift

import (
	"fmt"
	"slices"
	"strings"
)

func decodeBase58(s string) ([]byte, error) {
	idx := map[byte]int{}
	for i, c := range base58Alphabet {
		idx[c] = i
	}
	num := []byte{0}
	for i := range len(s) {
		v, ok := idx[s[i]]
		if !ok {
			return nil, fmt.Errorf("invalid base58 char %q", s[i])
		}
		carry := v
		for j := range slices.Backward(num) {
			carry += 58 * int(num[j])
			num[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			num = append([]byte{byte(carry & 0xff)}, num...)
			carry >>= 8
		}
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	for len(num) > 1 && num[0] == 0 {
		num = num[1:]
	}
	return append(make([]byte, zeros), num...), nil
}

func cryptoClassical(b *strings.Builder, data []byte, op, key string) error {
	s := strings.TrimSpace(string(data))
	switch op {
	case "reverse":
		runes := []rune(string(data))
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		fmt.Fprintf(b, "reverse:\n%s\n", previewBytes([]byte(string(runes)), 2000))
	case "atbash":
		fmt.Fprintf(b, "atbash:\n%s\n", atbash(s))
	case "morse":
		out, err := decodeMorse(s)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "morse decoded:\n%s\n", out)
	case "bacon":
		out, err := decodeBacon(s)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "bacon decoded:\n%s\n", out)
	case "binary":
		out, err := decodeBinary(s)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "binary decoded (%d bytes):\n%s\n", len(out), previewBytes(out, 2000))
	case "vigenere":
		out, err := vigenereDecrypt(s, key)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "vigenere decoded:\n%s\n", out)
	default:
		return fmt.Errorf("unknown operation %q", op)
	}
	return nil
}

func atbash(s string) string {
	out := []byte(s)
	for i, c := range out {
		switch {
		case c >= 'a' && c <= 'z':
			out[i] = 'a' + ('z' - c)
		case c >= 'A' && c <= 'Z':
			out[i] = 'A' + ('Z' - c)
		}
	}
	return string(out)
}

var morseTable = map[string]string{
	".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f",
	"--.": "g", "....": "h", "..": "i", ".---": "j", "-.-": "k", ".-..": "l",
	"--": "m", "-.": "n", "---": "o", ".--.": "p", "--.-": "q", ".-.": "r",
	"...": "s", "-": "t", "..-": "u", "...-": "v", ".--": "w", "-..-": "x",
	"-.--": "y", "--..": "z", ".----": "1", "..---": "2", "...--": "3",
	"....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8",
	"----.": "9", "-----": "0", ".-.-.-": ".", "--..--": ",", "..--..": "?",
	"-..-.": "/", "-....-": "-", "-.--.": "(", "-.--.-": ")", ".----.": "'",
	"-...-": "=", ".-.-.": "+",
}

func decodeMorse(s string) (string, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", fmt.Errorf("empty morse input")
	}
	var b strings.Builder
	decoded := 0
	for _, token := range fields {
		if token == "/" || token == "|" || token == "///" {
			b.WriteByte(' ')
			continue
		}
		if ch, ok := morseTable[token]; ok {
			b.WriteString(ch)
			decoded++
			continue
		}
		if strings.ContainsAny(token, ".-") {
			if ch, ok := morseTable[strings.TrimSpace(token)]; ok {
				b.WriteString(ch)
				decoded++
				continue
			}
		}
		return "", fmt.Errorf("unknown morse token %q (use spaces between letters and / or | between words)", token)
	}
	if decoded == 0 {
		return "", fmt.Errorf("no morse letters decoded")
	}
	return strings.TrimSpace(b.String()), nil
}

func decodeBacon(s string) (string, error) {
	var bits []byte
	for _, r := range strings.ToUpper(s) {
		switch r {
		case 'A':
			bits = append(bits, 0)
		case 'B':
			bits = append(bits, 1)
		}
	}
	if len(bits) == 0 || len(bits)%5 != 0 {
		return "", fmt.Errorf("bacon input needs a non-zero multiple of 5 A/B letters (got %d bits)", len(bits))
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	out := make([]byte, 0, len(bits)/5)
	for i := 0; i < len(bits); i += 5 {
		v := 0
		for _, bit := range bits[i : i+5] {
			v = v<<1 | int(bit)
		}
		if v >= len(alphabet) {
			return "", fmt.Errorf("bacon value %d out of range", v)
		}
		out = append(out, alphabet[v])
	}
	return string(out), nil
}

func decodeBinary(s string) ([]byte, error) {
	var bits []byte
	for _, r := range s {
		switch r {
		case '0', '1':
			bits = append(bits, byte(r-'0'))
		case ' ', '\n', '\t', '\r':
		}
	}
	if len(bits) == 0 || len(bits)%8 != 0 {
		return nil, fmt.Errorf("binary input needs a non-zero multiple of 8 bits (got %d bits)", len(bits))
	}
	out := make([]byte, 0, len(bits)/8)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for _, bit := range bits[i : i+8] {
			v = v<<1 | bit
		}
		out = append(out, v)
	}
	return out, nil
}

func vigenereDecrypt(s, key string) (string, error) {
	var k []int
	for _, r := range strings.ToLower(key) {
		if r >= 'a' && r <= 'z' {
			k = append(k, int(r-'a'))
		}
	}
	if len(k) == 0 {
		return "", fmt.Errorf("vigenere requires an alphabetic key")
	}
	out := []byte(s)
	idx := 0
	for i, c := range out {
		var base byte
		switch {
		case c >= 'a' && c <= 'z':
			base = 'a'
		case c >= 'A' && c <= 'Z':
			base = 'A'
		default:
			continue
		}
		shift := k[idx%len(k)]
		idx++
		out[i] = base + byte((int(c-base)-shift+26)%26)
	}
	return string(out), nil
}
