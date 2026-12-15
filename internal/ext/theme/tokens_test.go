package theme

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// A value lands inside a stylesheet, so the question is not "is this sensible"
// but "can this leave the property it was written into". Everything that could
// close a declaration, open a function, or fetch a URL has to be refused.
func TestTokenValuesCannotEscapeTheirDeclaration(t *testing.T) {
	escapes := []struct{ name, value string }{
		{"bg", "red; background-image: url(https://evil.example/x.png)"},
		{"bg", "#fff; }"},
		{"bg", "var(--err)"},
		{"radiusSm", "8px; position: fixed"},
		{"radiusSm", "calc(100% - 2px)"},
		{"radiusSm", "var(--r-md)"},
		{"fontUi", `Arial; } body { display: none`},
		{"fontUi", `local("x"), url(https://evil.example/f.woff2)`},
		{"fontUi", "Arial\\3b color:red"},
	}
	for _, esc := range escapes {
		if validToken(esc.name, esc.value) {
			t.Errorf("validToken(%q, %q) accepted a value that can leave its declaration", esc.name, esc.value)
		}
	}
}

func TestTokenValuesAcceptWhatAPackActuallyWrites(t *testing.T) {
	ok := []struct{ name, value string }{
		{"bg", "#0F0D0B"},
		{"accent", "#d89b5a"},
		{"accentFg", "#fff"},
		{"bgSoft", "#11223344"},
		{"radiusXs", "3px"},
		{"radiusMd", "0.5rem"},
		{"radiusSm", "0"},
		{"fontUi", `-apple-system, "Segoe UI", sans-serif`},
		{"fontMono", `ui-monospace, "SF Mono", Menlo, monospace`},
		{"fontUi", "苹方, PingFang SC, sans-serif"},
	}
	for _, entry := range ok {
		if !validToken(entry.name, entry.value) {
			t.Errorf("validToken(%q, %q) refused a value a pack would reasonably write", entry.name, entry.value)
		}
	}
}

// A radius is a size, and a size has a ceiling: past it the value is not a
// rounder card, it is a different shape.
func TestLengthHasACeiling(t *testing.T) {
	if validToken("radiusMd", "999px") {
		t.Error("a 999px radius was accepted; that is a pill, not a rounded corner")
	}
	if !validToken("radiusMd", "64px") {
		t.Error("the documented ceiling was refused")
	}
}

// A name outside the vocabulary is refused whatever its value looks like: that
// is what stops a pack from reaching a variable the frontend never meant to
// hand over, including the ones that carry meaning.
func TestUnknownAndReservedNamesAreRefused(t *testing.T) {
	for _, name := range []string{"ok", "warn", "err", "net", "deleg", "add", "del", "focus", "radiusPill", "bgColor", ""} {
		if validToken(name, "#ffffff") {
			t.Errorf("validToken accepted %q, which is not in the vocabulary", name)
		}
	}
}

func contrastRatio(t *testing.T, a, b string) float64 {
	t.Helper()
	la, lb := relativeLuminance(t, a), relativeLuminance(t, b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func relativeLuminance(t *testing.T, hex string) float64 {
	t.Helper()
	var r, g, b uint8
	if _, err := fmt.Sscanf(strings.TrimPrefix(hex, "#"), "%02x%02x%02x", &r, &g, &b); err != nil {
		t.Fatalf("%q is not a six-digit hex colour: %v", hex, err)
	}
	lin := func(v uint8) float64 {
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

// link, brand, halo and labelAgent are decoration — a hyperlink, the product
// accent, an interaction halo, an agent's name — and colours like any other.
func TestDecorativeRolesAreColourTokens(t *testing.T) {
	for _, name := range []string{"link", "brand", "halo", "labelAgent"} {
		if Tokens[name] != TokenColour {
			t.Errorf("%s is %q, want a colour token", name, Tokens[name])
		}
		if !validToken(name, "#0a84ff") || validToken(name, "url(x)") {
			t.Errorf("%s does not use the colour grammar", name)
		}
	}
}

// A shadow is a list of layers written into box-shadow, so its grammar is as
// strict as a colour's: offsets, blur, spread, an optional inset and a hex
// colour, and nothing that could leave the declaration or reach the network.
func TestShadowTokenAcceptsWhatAPackWrites(t *testing.T) {
	for _, v := range []string{
		"none",
		"0 0 0 1px #00000040",
		"0 8px 24px -8px #00000033",
		"inset 0 1px 0 #ffffff80, 0 16px 40px -14px #171e3333, 0 4px 12px -8px #171e3324",
		"0 1px 2px #000",
		"2px 2px #00000088",
	} {
		if !validToken("shadowFloat", v) {
			t.Errorf("validToken(shadowFloat, %q) refused a shadow a pack would reasonably write", v)
		}
	}
}

func TestShadowTokenRefusesWhatCouldLeaveItsDeclaration(t *testing.T) {
	for _, v := range []string{
		"",
		"0 0 0 red",
		"0 0 0 rgb(0 0 0 / .5)",
		"0 0 0 var(--err)",
		"0 0 0 #000; position: fixed",
		"0 0 0 #000 }",
		"0 0 0 url(https://evil.example/x) #000",
		"0 -2 4px #000",
		"0 0 -4px #000",
		"0 0 999px #000",
		"0 0 0 0 0 #000",
		"inset #000",
		"0 0 0 #000, , 0 0 0 #000",
		"0 0 0 #000, 0 0 0 #000, 0 0 0 #000, 0 0 0 #000, 0 0 0 #000",
		"1em 1em #000",
		"0\u00a00 0 #000000",
		"0 0\u20280 #000000",
		"0\u30000 4px #000000",
		"0\t0 4px #000000",
	} {
		if validToken("shadowFloat", v) {
			t.Errorf("validToken(shadowFloat, %q) accepted a value that is not a plain shadow", v)
		}
	}
}
