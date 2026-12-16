package config

import (
	"fmt"
	"strconv"
	"strings"
)

// DiskConfig bounds disk_inspect & plaso_timeline's isolated containers. User
// or global only, so a project file cannot swap an image or raise a limit.
type DiskConfig struct {
	Runtime    string `toml:"runtime"`
	TSKImage   string `toml:"tsk_image"`
	PlasoImage string `toml:"plaso_image"`
	Memory     string `toml:"memory"`
	CPUs       string `toml:"cpus"`
}

// MemoryOr is the container memory limit, 4g by default.
func (d DiskConfig) MemoryOr() string {
	if m := strings.TrimSpace(d.Memory); m != "" {
		return m
	}
	return "4g"
}

// CPUsOr is the container CPU limit, 2 by default.
func (d DiskConfig) CPUsOr() string {
	if c := strings.TrimSpace(d.CPUs); c != "" {
		return c
	}
	return "2"
}

func renderDisk(b *strings.Builder, d DiskConfig) {
	if d == (DiskConfig{}) {
		return
	}
	b.WriteString("[sift.disk]   # isolated Sleuth Kit & plaso containers, user/global only\n")
	for _, kv := range [][2]string{{"runtime", d.Runtime}, {"tsk_image", d.TSKImage}, {"plaso_image", d.PlasoImage}, {"memory", d.Memory}, {"cpus", d.CPUs}} {
		if kv[1] != "" {
			fmt.Fprintf(b, "%s = %s\n", kv[0], strconv.Quote(kv[1]))
		}
	}
	b.WriteString("\n")
}
