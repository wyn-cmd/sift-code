package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	diskDefaultRows  = 200
	diskMaxRows      = 2000
	diskDefaultBytes = 4096
	diskMaxBytes     = 65536
	diskDefaultSecs  = 120
	diskMaxSecs      = 900
	diskMaxOffset    = int64(1) << 40
)

// diskOpSpec says which options a Sleuth Kit command accepts. The commands
// are read-only: tsk_recover, mactime & anything that writes files are absent.
type diskOpSpec struct {
	offset    bool
	fstype    bool
	needInode bool
	listing   bool
	content   bool
}

var diskOps = map[string]diskOpSpec{
	"img_stat": {},
	"mmls":     {offset: true},
	"fsstat":   {offset: true, fstype: true},
	"fls":      {offset: true, fstype: true, listing: true},
	"istat":    {offset: true, fstype: true, needInode: true},
	"icat":     {offset: true, fstype: true, needInode: true, content: true},
}

var (
	diskImageTypes = []string{"raw", "ewf", "vmdk", "vhd"}
	diskFSTypes    = []string{"ntfs", "fat", "fat12", "fat16", "fat32", "exfat", "ext", "ext2", "ext3", "ext4", "hfs", "apfs", "iso9660", "ufs"}
	diskInodeRe    = regexp.MustCompile(`^[0-9]+(-[0-9]+){0,2}$`)
)

func diskOpNames() []string {
	names := make([]string, 0, len(diskOps))
	for k := range diskOps {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

type diskInspectArgs struct {
	Image          string `json:"image"`
	Op             string `json:"op"`
	Offset         int64  `json:"offset"`
	Inode          string `json:"inode"`
	Recursive      bool   `json:"recursive"`
	DeletedOnly    bool   `json:"deleted_only"`
	Times          bool   `json:"times"`
	FSType         string `json:"fstype"`
	ImageType      string `json:"image_type"`
	Filter         string `json:"filter"`
	MaxRows        int    `json:"max_rows"`
	MaxBytes       int    `json:"max_bytes"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func diskReject(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDiskArgRejected, fmt.Sprintf(format, a...))
}

// buildDiskInspectArgs vets every field against its allow-list or pattern &
// returns the argument vector, none of which can start with a dash that did not
// come from this function.
func buildDiskInspectArgs(in diskInspectArgs) (diskOpSpec, []string, error) {
	op := strings.TrimSpace(in.Op)
	spec, ok := diskOps[op]
	if !ok {
		return spec, nil, diskReject("%q is not a read-only Sleuth Kit command (use %s)", op, strings.Join(diskOpNames(), ", "))
	}
	var args []string
	if it := strings.TrimSpace(in.ImageType); it != "" {
		if !slices.Contains(diskImageTypes, it) {
			return spec, nil, diskReject("image_type %q (use %s)", it, strings.Join(diskImageTypes, ", "))
		}
		args = append(args, "-i", it)
	}
	if in.Offset < 0 || in.Offset > diskMaxOffset {
		return spec, nil, diskReject("offset %d is not a sector number", in.Offset)
	}
	if in.Offset > 0 {
		if !spec.offset {
			return spec, nil, diskReject("%s does not take an offset", op)
		}
		args = append(args, "-o", strconv.FormatInt(in.Offset, 10))
	}
	if ft := strings.TrimSpace(in.FSType); ft != "" {
		if !spec.fstype {
			return spec, nil, diskReject("%s does not take a fstype", op)
		}
		if !slices.Contains(diskFSTypes, ft) {
			return spec, nil, diskReject("fstype %q (use %s)", ft, strings.Join(diskFSTypes, ", "))
		}
		args = append(args, "-f", ft)
	}
	if spec.listing {
		if in.Recursive {
			args = append(args, "-r", "-p")
		}
		if in.Times {
			args = append(args, "-l")
		}
		if in.DeletedOnly {
			args = append(args, "-d")
		}
	} else if in.Recursive || in.Times || in.DeletedOnly {
		return spec, nil, diskReject("recursive, times & deleted_only apply to fls only")
	}
	args = append(args, diskEvidenceMount)
	inode := strings.TrimSpace(in.Inode)
	switch {
	case inode == "" && spec.needInode:
		return spec, nil, diskReject("%s needs an inode", op)
	case inode != "" && !spec.needInode && !spec.listing:
		return spec, nil, diskReject("%s does not take an inode", op)
	case inode != "" && !diskInodeRe.MatchString(inode):
		return spec, nil, diskReject("inode %q (use a number such as 14 or an NTFS address such as 5-128-1)", inode)
	case inode != "":
		args = append(args, inode)
	}
	return spec, args, nil
}

type diskInspectTool struct {
	host *diskHost
}

func newDiskInspectTool(root string, ep DiskEndpoint) *diskInspectTool {
	return &diskInspectTool{host: newDiskHost(root, ep)}
}

func (t *diskInspectTool) Name() string { return "disk_inspect" }

func (t *diskInspectTool) ReadOnly() bool { return true }

func (t *diskInspectTool) Description() string {
	return "Read-only disk forensics with The Sleuth Kit inside an isolated, networkless container (read-only image mount, CPU/memory limits, fixed command allow-list). Lists the partition table, file system details & files (including deleted names), shows one inode's metadata, & reads file content. Never writes to the image or recovers files to disk."
}

func (t *diskInspectTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"image": map[string]any{"type": "string", "description": "Workspace-relative path to a single-file disk image (raw dd, or one-segment E01/VMDK/VHD)."},
			"op": map[string]any{
				"type":        "string",
				"enum":        diskOpNames(),
				"description": "img_stat: image format & size. mmls: partition table. fsstat: file system details. fls: list files. istat: one inode's metadata. icat: one file's content.",
			},
			"offset":          map[string]any{"type": "integer", "description": "Partition start in 512-byte sectors, as mmls reports it. Needed for fsstat, fls, istat & icat when the image holds a partition table."},
			"inode":           map[string]any{"type": "string", "description": "Inode or NTFS address (14, 5-128-1). Required for istat & icat; for fls it names the directory to list (default: the root)."},
			"recursive":       map[string]any{"type": "boolean", "description": "fls: descend into directories, printing full paths."},
			"deleted_only":    map[string]any{"type": "boolean", "description": "fls: show deleted entries only."},
			"times":           map[string]any{"type": "boolean", "description": "fls: add modified, accessed, changed & created times, size, gid & uid."},
			"fstype":          map[string]any{"type": "string", "enum": diskFSTypes, "description": "Force the file system type when detection fails."},
			"image_type":      map[string]any{"type": "string", "enum": diskImageTypes, "description": "Force the image format when detection fails."},
			"filter":          map[string]any{"type": "string", "description": "fls: case-insensitive substring a row must contain, applied before max_rows."},
			"max_rows":        map[string]any{"type": "integer", "description": "fls: rows to return (default 200, max 2000)."},
			"max_bytes":       map[string]any{"type": "integer", "description": "icat: bytes to show (default 4096, max 65536). Non-text content is shown as a hex dump."},
			"timeout_seconds": map[string]any{"type": "integer", "description": "Container timeout in seconds (default 120, max 900)."},
		},
		"required": []string{"image", "op"},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

func (t *diskInspectTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var in diskInspectArgs
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("disk_inspect: invalid args: %w", err)
	}
	spec, args, err := buildDiskInspectArgs(in)
	if err != nil {
		return "", fmt.Errorf("disk_inspect: %w", err)
	}
	evidence, err := resolveEvidenceFile(t.host.root, in.Image, ErrDiskEvidenceFile)
	if err != nil {
		return "", fmt.Errorf("disk_inspect: %w", err)
	}
	ep, bin, image, err := t.host.ready(ctx, diskSleuthKit)
	if err != nil {
		return "", fmt.Errorf("disk_inspect: %w", err)
	}
	op := strings.TrimSpace(in.Op)
	res, err := t.host.runIn(ctx, ep, bin, diskRun{image: image, entrypoint: op, evidence: evidence, tmpfs: "64m", args: args},
		clampTimeout(in.TimeoutSeconds, diskDefaultSecs, diskMaxSecs))
	if err != nil {
		return "", fmt.Errorf("disk_inspect: %w", err)
	}
	if res.exitCode != 0 {
		return "", fmt.Errorf("disk_inspect: %s failed (exit %d): %w (%s)", op, res.exitCode, ErrDiskOutput, stderrTail(res.stderr))
	}
	label := fmt.Sprintf("disk_inspect %s (%s)", op, filepath.Base(in.Image))
	var out string
	switch {
	case spec.listing:
		out = renderDiskListing(label, res.stdout, in)
	case spec.content:
		out = renderDiskContent(label, in.Inode, res.stdout, res.truncated, clampCount(in.MaxBytes, diskDefaultBytes, diskMaxBytes))
	default:
		out = label + "\n" + strings.TrimRight(string(res.stdout), "\n") + "\n"
	}
	if res.stderr != "" {
		out += "\n(" + op + " reported: " + stderrTail(res.stderr) + ")\n"
	}
	if res.truncated && !spec.content {
		out += "\n(output reached the 16 MiB cap, narrow with inode, filter or deleted_only)\n"
	}
	return capRender(out), nil
}

// parseFLS splits fls output into columns. A line that does not read as an
// entry is kept in notes, never dropped.
func parseFLS(out string, long bool) (cols []string, rows [][]string, notes []string) {
	cols = []string{"type", "inode", "deleted", "name"}
	if long {
		cols = append(cols, "modified", "accessed", "changed", "created", "size", "gid", "uid")
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		head, rest, ok := strings.Cut(line, ":\t")
		fields := strings.Fields(head)
		if !ok || len(fields) < 2 {
			notes = append(notes, line)
			continue
		}
		deleted := ""
		if slices.Contains(fields[1:len(fields)-1], "*") {
			deleted = "yes"
		}
		row := []string{fields[0], fields[len(fields)-1], deleted}
		row = append(row, strings.Split(rest, "\t")...)
		rows = append(rows, row)
	}
	return cols, rows, notes
}

func renderDiskListing(label string, out []byte, in diskInspectArgs) string {
	cols, rows, notes := parseFLS(string(out), in.Times)
	total := len(rows)
	if f := strings.TrimSpace(in.Filter); f != "" {
		rows = filterVolatilityRows(rows, f)
		label = fmt.Sprintf("%s (filter=%q matched %d/%d)", label, f, len(rows), total)
	}
	rendered := renderRows(label, cols, rows, clampCount(in.MaxRows, diskDefaultRows, diskMaxRows))
	for _, n := range notes {
		rendered += "note: " + n + "\n"
	}
	return rendered
}

func renderDiskContent(label, inode string, data []byte, cut bool, max int) string {
	text, hexed := evidenceText(data, max)
	size := fmt.Sprintf("%d bytes", len(data))
	if cut {
		size = fmt.Sprintf("at least %d bytes (the container's output reached its cap)", len(data))
	}
	shown := min(len(data), max)
	form := "text"
	if hexed {
		form = "hex dump"
	}
	return fmt.Sprintf("%s inode %s: %s, showing the first %d as %s\n%s\n", label, strings.TrimSpace(inode), size, shown, form, strings.TrimRight(text, "\n"))
}
