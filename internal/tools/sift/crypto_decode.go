package sift

import (
	"context"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// cryptoDecodeTool is an offline encoding & classical-cipher analysis helper:
// it decodes common encodings, brute-forces Caesar & single-byte XOR, & reports
// entropy, character statistics, & a likely hash type. It recovers no real
// cryptographic keys; that is maths the caller does with the evidence.
type cryptoDecodeTool struct{ root string }

func newCryptoDecodeTool(root string) *cryptoDecodeTool { return &cryptoDecodeTool{root: root} }

func (t *cryptoDecodeTool) Name() string   { return "crypto_decode" }
func (t *cryptoDecodeTool) ReadOnly() bool { return true }
func (t *cryptoDecodeTool) Description() string {
	return "Offline encoding & classical-cipher analysis of a string (text) or a workspace file (path). op=detect (default) auto-tries base64/base32/hex/url/ascii85/base58, reports entropy, charset, index of coincidence, & a likely hash type, & flags any flag-like decode. Other ops decode or analyse directly: base64, base32, hex, url, ascii85, base58, rot (key=shift, or all 25), xor (key as text or 0x-hex, or single-byte brute scored for English), frequency, hashid. Static analysis only; it recovers no real cryptographic keys."
}

func (t *cryptoDecodeTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "text": { "type": "string", "description": "Literal input. One of text or path is required." },
    "path": { "type": "string", "description": "Workspace-relative file to read as input instead of text." },
    "op": { "type": "string", "enum": ["detect","base64","base32","hex","url","ascii85","base58","rot","xor","frequency","hashid"], "description": "Operation (default detect)." },
    "key": { "type": "string", "description": "xor key (text, or 0x-prefixed hex); or rot shift (a number). Omit xor/rot key to brute-force." },
    "max_bytes": { "type": "integer", "description": "Input bytes to read (default 65536, max 1048576)." }
  }
}`)
}

const cryptoMaxInput = 1 << 20

func (t *cryptoDecodeTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	args := struct {
		Text     string `json:"text"`
		Path     string `json:"path"`
		Op       string `json:"op"`
		Key      string `json:"key"`
		MaxBytes int    `json:"max_bytes"`
	}{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("crypto_decode: invalid args: %w", err)
	}
	limit := clampCount(args.MaxBytes, 65536, cryptoMaxInput)
	var data []byte
	switch {
	case args.Text != "":
		data = []byte(args.Text)
	case strings.TrimSpace(args.Path) != "":
		rel, err := scannerHost{root: t.root}.confine(args.Path, "")
		if err != nil {
			return "", fmt.Errorf("crypto_decode: %w", err)
		}
		b, err := readFileLimited(t.root, rel, limit)
		if err != nil {
			return "", fmt.Errorf("crypto_decode: %w", err)
		}
		data = b
	default:
		return "", fmt.Errorf("crypto_decode: provide text or path")
	}
	if len(data) > limit {
		data = data[:limit]
	}
	op := args.Op
	if op == "" {
		op = "detect"
	}
	var b strings.Builder
	switch op {
	case "detect":
		cryptoDetect(&b, data)
	case "base64", "base32", "hex", "url", "ascii85", "base58":
		out, err := decodeNamed(op, strings.TrimSpace(string(data)))
		if err != nil {
			return "", fmt.Errorf("crypto_decode: %s: %w", op, err)
		}
		fmt.Fprintf(&b, "%s decoded (%d bytes):\n%s\n", op, len(out), previewBytes(out, 2000))
	case "rot":
		cryptoRot(&b, data, args.Key)
	case "xor":
		cryptoXor(&b, data, args.Key)
	case "frequency":
		cryptoFrequency(&b, data)
	case "hashid":
		cryptoHashID(&b, strings.TrimSpace(string(data)))
	default:
		return "", fmt.Errorf("crypto_decode: unknown op %q", op)
	}
	return capRender(b.String()), nil
}

var base58Alphabet = []byte("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

func decodeNamed(op, s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	switch op {
	case "base64":
		if out, err := base64.StdEncoding.DecodeString(s); err == nil {
			return out, nil
		}
		return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	case "base32":
		return base32.StdEncoding.DecodeString(strings.ToUpper(s))
	case "hex":
		return hex.DecodeString(strings.Map(dropSpace, s))
	case "url":
		d, err := url.QueryUnescape(s)
		return []byte(d), err
	case "ascii85":
		dst := make([]byte, len(s))
		n, _, err := ascii85.Decode(dst, []byte(strings.Trim(s, "<~>")), true)
		return dst[:n], err
	case "base58":
		return decodeBase58(s)
	}
	return nil, fmt.Errorf("unknown encoding")
}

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

func dropSpace(r rune) rune {
	if r == ' ' || r == '\n' || r == '\t' || r == '\r' {
		return -1
	}
	return r
}

func cryptoDetect(b *strings.Builder, data []byte) {
	s := strings.TrimSpace(string(data))
	fmt.Fprintf(b, "input: %d bytes, entropy %.2f bits/byte\n", len(data), byteEntropy(data))
	fmt.Fprintf(b, "charset: %s\n", charsetOf(s))
	if len(s) <= 256 {
		if h := hashShape(s); h != "" {
			fmt.Fprintf(b, "shape: looks like %s\n", h)
		}
	}
	b.WriteString("\ndecode attempts (printable results only):\n")
	any := false
	for _, enc := range []string{"base64", "base32", "hex", "ascii85", "base58", "url"} {
		out, err := decodeNamed(enc, s)
		if err != nil || len(out) == 0 || !mostlyPrintable(out) || string(out) == s {
			continue
		}
		any = true
		tag := ""
		if looksLikeFlag(out) {
			tag = "  <-- flag-like"
		}
		fmt.Fprintf(b, "  %-8s %s%s\n", enc+":", oneLine(previewBytes(out, 200), 200), tag)
	}
	if !any {
		b.WriteString("  (nothing decoded cleanly to printable text)\n")
	}
	ic := indexOfCoincidence(data)
	fmt.Fprintf(b, "\nindex of coincidence: %.4f (English ~0.067, random ~0.038; low suggests polyalphabetic such as Vigenere/XOR)\n", ic)
}

func cryptoRot(b *strings.Builder, data []byte, key string) {
	if n, ok := parseInt(key); ok {
		fmt.Fprintf(b, "ROT%d:\n%s\n", ((n%26)+26)%26, caesar(data, n))
		return
	}
	b.WriteString("all Caesar shifts (flag-like marked):\n")
	for n := 1; n < 26; n++ {
		out := caesar(data, n)
		tag := ""
		if looksLikeFlag([]byte(out)) {
			tag = "  <-- flag-like"
		}
		fmt.Fprintf(b, "  ROT%-2d %s%s\n", n, oneLine(out, 160), tag)
	}
}

func caesar(data []byte, n int) string {
	n = ((n % 26) + 26) % 26
	out := make([]byte, len(data))
	for i, c := range data {
		switch {
		case c >= 'a' && c <= 'z':
			out[i] = 'a' + byte((int(c-'a')+n)%26)
		case c >= 'A' && c <= 'Z':
			out[i] = 'A' + byte((int(c-'A')+n)%26)
		default:
			out[i] = c
		}
	}
	return string(out)
}

func cryptoXor(b *strings.Builder, data []byte, key string) {
	if k := strings.TrimSpace(key); k != "" {
		kb := []byte(k)
		if strings.HasPrefix(strings.ToLower(k), "0x") {
			d, err := hex.DecodeString(k[2:])
			if err != nil {
				fmt.Fprintf(b, "xor key %q is not valid hex: %v\n", k, err)
				return
			}
			kb = d
		}
		fmt.Fprintf(b, "XOR with key %q (%d bytes):\n%s\n", k, len(kb), previewBytes(xorBytes(data, kb), 2000))
		return
	}
	type cand struct {
		key   byte
		score float64
		out   []byte
	}
	var cands []cand
	for k := range 256 {
		out := xorBytes(data, []byte{byte(k)})
		cands = append(cands, cand{byte(k), englishScore(out), out})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
	b.WriteString("single-byte XOR brute force, best 5 by English score:\n")
	for i := 0; i < 5 && i < len(cands); i++ {
		c := cands[i]
		tag := ""
		if looksLikeFlag(c.out) {
			tag = "  <-- flag-like"
		}
		fmt.Fprintf(b, "  key 0x%02x score %.2f: %s%s\n", c.key, c.score, oneLine(previewBytes(c.out, 160), 160), tag)
	}
}

// englishScore rewards printable text weighted toward common English letters.
func englishScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	const common = "etaoin shrdlu"
	score := 0.0
	for _, c := range b {
		switch {
		case c == ' ':
			score += 2
		case strings.IndexByte(common, c|0x20) >= 0:
			score += 1.5
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			score += 1
		case c >= 0x20 && c < 0x7f:
			score += 0.3
		case c == '\n' || c == '\t':
			score += 0.3
		default:
			score -= 2
		}
	}
	return score / float64(len(b))
}

func xorBytes(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}

func cryptoFrequency(b *strings.Builder, data []byte) {
	var counts [256]int
	letters := 0
	for _, c := range data {
		counts[c]++
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			letters++
		}
	}
	type kv struct {
		c byte
		n int
	}
	var top []kv
	for c := range 256 {
		if counts[c] > 0 {
			top = append(top, kv{byte(c), counts[c]})
		}
	}
	sort.Slice(top, func(i, j int) bool { return top[i].n > top[j].n })
	fmt.Fprintf(b, "%d bytes, %d letters, entropy %.2f, IC %.4f\n", len(data), letters, byteEntropy(data), indexOfCoincidence(data))
	b.WriteString("most frequent bytes:\n")
	for i, e := range top {
		if i >= 16 {
			break
		}
		fmt.Fprintf(b, "  %s x%d\n", byteLabel(e.c), e.n)
	}
}

func byteLabel(c byte) string {
	if c >= 0x20 && c < 0x7f {
		return fmt.Sprintf("0x%02x %q", c, string(c))
	}
	return fmt.Sprintf("0x%02x", c)
}

func cryptoHashID(b *strings.Builder, s string) {
	if h := hashShape(s); h != "" {
		fmt.Fprintf(b, "%q\nlikely: %s\n", oneLine(s, 120), h)
		return
	}
	fmt.Fprintf(b, "%q\nno common hash shape matched (len %d)\n", oneLine(s, 120), len(s))
}

func hashShape(s string) string {
	s = strings.TrimSpace(s)
	for prefix, name := range map[string]string{
		"$2a$": "bcrypt", "$2b$": "bcrypt", "$2y$": "bcrypt",
		"$argon2": "argon2", "$6$": "sha512crypt", "$5$": "sha256crypt",
		"$1$": "md5crypt", "$y$": "yescrypt", "{SSHA}": "salted SHA1 (LDAP)",
	} {
		if strings.HasPrefix(s, prefix) {
			return name
		}
	}
	if isHex(s) {
		switch len(s) {
		case 32:
			return "MD5 / MD4 / NTLM (32 hex)"
		case 40:
			return "SHA-1 (40 hex)"
		case 56:
			return "SHA-224 (56 hex)"
		case 64:
			return "SHA-256 (64 hex)"
		case 96:
			return "SHA-384 (96 hex)"
		case 128:
			return "SHA-512 (128 hex)"
		}
	}
	return ""
}

func byteEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range data {
		counts[c]++
	}
	e := 0.0
	n := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

func indexOfCoincidence(data []byte) float64 {
	var counts [256]int
	total := 0
	for _, c := range data {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			lc := c | 0x20
			counts[lc]++
			total++
		}
	}
	if total < 2 {
		return 0
	}
	sum := 0
	for _, c := range counts {
		sum += c * (c - 1)
	}
	return float64(sum) / float64(total*(total-1))
}

func charsetOf(s string) string {
	if s == "" {
		return "empty"
	}
	if isHex(s) {
		return "hex"
	}
	allB64, allB32 := true, true
	for i := range len(s) {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			allB64 = false
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') || c == '=') {
			allB32 = false
		}
	}
	switch {
	case allB32:
		return "base32 alphabet"
	case allB64:
		return "base64 alphabet"
	default:
		return "mixed/printable"
	}
}

func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func mostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	ok := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\t' || c == '\r' {
			ok++
		}
	}
	return float64(ok)/float64(len(b)) >= 0.9
}

func looksLikeFlag(b []byte) bool {
	s := strings.ToLower(string(b))
	return strings.Contains(s, "flag{") || strings.Contains(s, "ctf{") || strings.Contains(s, "lnc{") || strings.Contains(s, "flag:")
}

func previewBytes(b []byte, n int) string {
	if mostlyPrintable(b) {
		s := string(b)
		if len(s) > n {
			return s[:n] + "...[truncated]"
		}
		return s
	}
	h := hex.EncodeToString(b)
	if len(h) > n*2 {
		h = h[:n*2] + "...[truncated]"
	}
	return "(binary) hex: " + h
}

func parseInt(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	}
	n := 0
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if neg {
		n = -n
	}
	return n, true
}

// readFileLimited reads at most limit+1 bytes of a confined workspace file.
func readFileLimited(root, rel string, limit int) ([]byte, error) {
	abs := filepath.Join(root, rel)
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory; name a file", rel)
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, limit+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}
