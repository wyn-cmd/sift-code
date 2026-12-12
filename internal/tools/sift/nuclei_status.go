package sift

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// NucleiStatus is what doctor and the CLI report about the local Nuclei install.
type NucleiStatus struct {
	Path, Version string
	TemplatesDir  string
	// TemplatesAge is how long ago the newest top-level template entry changed.
	TemplatesAge string
}

// ProbeNuclei finds nuclei and its templates. It runs only "nuclei -version" with
// the update check off, which reaches no network.
func ProbeNuclei(ctx context.Context, templatesDir string) NucleiStatus {
	var st NucleiStatus
	if path, err := exec.LookPath("nuclei"); err == nil {
		st.Path = path
		vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(vctx, path, "-version", "-duc", "-nc").CombinedOutput()
		for line := range strings.SplitSeq(string(out), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "Nuclei Engine Version: "); ok {
				st.Version = v
			}
		}
	}
	tpl := ProbeNucleiTemplates(templatesDir)
	st.TemplatesDir, st.TemplatesAge = tpl.TemplatesDir, tpl.TemplatesAge
	return st
}

// ProbeNucleiTemplates reports the templates directory alone, running nothing.
func ProbeNucleiTemplates(dir string) NucleiStatus {
	var st NucleiStatus
	if info, err := os.Stat(dir); dir != "" && err == nil && info.IsDir() {
		st.TemplatesDir = dir
		st.TemplatesAge = ageOfNewest(dir)
	}
	return st
}

func ageOfNewest(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "unknown"
	}
	var newest time.Time
	for _, e := range entries {
		if info, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() {
		return "unknown"
	}
	days := int(time.Since(newest).Hours() / 24)
	if days == 0 {
		return "today"
	}
	if days == 1 {
		return "1 day ago"
	}
	return strconv.Itoa(days) + " days ago"
}
