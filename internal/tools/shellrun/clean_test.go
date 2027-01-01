package shellrun

import "testing"

func TestCleanShellOutput(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "plain text unchanged",
			in:   "ok\tpkg/foo\t0.012s\n",
			want: "ok\tpkg/foo\t0.012s\n",
		},
		{
			name: "preserves CRLF endings",
			in:   "FIND: 参数格式不正确\r\nsecond\r\n",
			want: "FIND: 参数格式不正确\r\nsecond\r\n",
		},
		{
			name: "strips ANSI colors and cursor clears",
			in:   "\x1b[32mPASS\x1b[0m \x1b[1;34mpkg/bar\x1b[0m\n",
			want: "PASS pkg/bar\n",
		},
		{
			name: "strips OSC sequences with BEL and ST",
			in:   "\x1b]8;;https://example.com\x07link\x1b]8;;\x07 and \x1b]0;title\x1b\\done\n",
			want: "link and done\n",
		},
		{
			name: "collapses bare CR progress bar",
			in:   "10%\r50%\r100%\nnext\n",
			want: "100%\nnext\n",
		},
		{
			name: "collapses ANSI plus bare CR progress with CRLF ending",
			in:   "\x1b[2Kloading...\r\x1b[2K\x1b[32mdone\x1b[0m\r\n",
			want: "done\r\n",
		},
		{
			name: "keeps last non-empty segment on trailing bare CR",
			in:   "working...\r",
			want: "working...",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cleanShellOutput(tc.in); got != tc.want {
				t.Fatalf("cleanShellOutput(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
