package i18n

import "testing"

func TestNormalizePOSIXLocales(t *testing.T) {
	for _, tt := range []struct{ locale, want string }{
		{"C", "en"}, {"POSIX", "en"}, {"C.UTF-8", "en"},
		{"C.ISO8859-1", "en"}, {"POSIX.UTF-8", "en"}, {"POSIX.ASCII", "en"},
		{"  c.utf-8  ", "en"}, {"", ""}, {"   ", ""},
		{"zh-Hans-CN", "zh"}, {"zh_TW.UTF-8", "zh-TW"}, {"en-US", "en"},
		{"ca-ES", ""}, {"posix-extra", ""},
	} {
		t.Run(tt.locale, func(t *testing.T) {
			if got := normalize(tt.locale); got != tt.want {
				t.Fatalf("normalize(%q) = %q, want %q", tt.locale, got, tt.want)
			}
		})
	}
}
