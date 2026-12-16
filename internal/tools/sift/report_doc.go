package sift

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

type blockKind int

const (
	bkHeading blockKind = iota
	bkPara
	bkBullets
	bkTable
	bkCode
	bkPageBreak
)

// docCell is one table cell. Fill is a six-digit hex colour, or empty.
type docCell struct {
	Text string
	Fill string
	Bold bool
}

type docBlock struct {
	Kind  blockKind
	Level int // heading level 1-3
	Text  string
	Items []string
	// Numbered lists Items as 1. 2. 3. instead of bullets.
	Numbered bool
	Head     []string
	Rows     [][]docCell
	Widths   []int // relative column widths
}

// reportDoc is the format-neutral report the four writers render, so the same
// content reaches Markdown, DOCX, ODT & PDF.
type reportDoc struct {
	Theme          *reportTheme
	Logo           *reportLogo
	chapterNo      int
	HeaderRight    string
	Title          string
	Subtitle       string
	Classification string
	Cover          [][2]string
	Created        time.Time
	Blocks         []docBlock
}

func (d *reportDoc) heading(level int, text string) {
	d.Blocks = append(d.Blocks, docBlock{Kind: bkHeading, Level: level, Text: cleanText(text)})
}

// chapter writes a numbered level-1 heading; the number follows the order the chapters are written in.
func (d *reportDoc) chapter(title string) {
	d.chapterNo++
	d.heading(1, fmt.Sprintf("%d. %s", d.chapterNo, title))
}
func (d *reportDoc) para(text string) {
	if text = strings.TrimSpace(cleanText(text)); text != "" {
		d.Blocks = append(d.Blocks, docBlock{Kind: bkPara, Text: text})
	}
}
func (d *reportDoc) bullets(items ...string) {
	var out []string
	for _, it := range items {
		if it = strings.TrimSpace(cleanText(it)); it != "" {
			out = append(out, it)
		}
	}
	if len(out) > 0 {
		d.Blocks = append(d.Blocks, docBlock{Kind: bkBullets, Items: out})
	}
}
func (d *reportDoc) numbered(items ...string) {
	d.bullets(items...)
	if n := len(d.Blocks); n > 0 && d.Blocks[n-1].Kind == bkBullets {
		d.Blocks[n-1].Numbered = true
	}
}

func (d *reportDoc) code(text string) {
	if text = strings.TrimRight(cleanText(text), "\n "); text != "" {
		d.Blocks = append(d.Blocks, docBlock{Kind: bkCode, Text: text})
	}
}
func (d *reportDoc) table(head []string, widths []int, rows [][]docCell) {
	if len(rows) > 0 {
		d.Blocks = append(d.Blocks, docBlock{Kind: bkTable, Head: head, Widths: widths, Rows: rows})
	}
}
func (d *reportDoc) pageBreak() { d.Blocks = append(d.Blocks, docBlock{Kind: bkPageBreak}) }

func plainRow(cells ...string) []docCell {
	row := make([]docCell, len(cells))
	for i, c := range cells {
		row[i] = docCell{Text: cleanText(c)}
	}
	return row
}

// cleanText drops characters no XML or PDF writer can carry, & normalises line ends.
func cleanText(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || r == 0xfffe || r == 0xffff || (r >= 0xd800 && r <= 0xdfff):
			return -1
		case unicode.Is(unicode.Cf, r) && r != 0x200d:
			return -1
		}
		return r
	}, s)
}

func (d *reportDoc) headings(level int) []string {
	var out []string
	for _, b := range d.Blocks {
		if b.Kind == bkHeading && b.Level == level {
			out = append(out, b.Text)
		}
	}
	return out
}

func mdCell(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", "<br>")
	return strings.TrimSpace(s)
}

func (d *reportDoc) markdown() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", d.Title)
	if d.Subtitle != "" {
		fmt.Fprintf(&b, "%s\n\n", d.Subtitle)
	}
	if d.Classification != "" {
		fmt.Fprintf(&b, "**%s**\n\n", strings.ToUpper(d.Classification))
	}
	if len(d.Cover) > 0 {
		b.WriteString("| | |\n|---|---|\n")
		for _, kv := range d.Cover {
			fmt.Fprintf(&b, "| **%s** | %s |\n", mdCell(kv[0]), mdCell(kv[1]))
		}
		b.WriteString("\n")
	}
	for _, blk := range d.Blocks {
		switch blk.Kind {
		case bkHeading:
			fmt.Fprintf(&b, "%s %s\n\n", strings.Repeat("#", blk.Level+1), blk.Text)
		case bkPara:
			b.WriteString(blk.Text + "\n\n")
		case bkBullets:
			for i, it := range blk.Items {
				marker := "-"
				if blk.Numbered {
					marker = fmt.Sprintf("%d.", i+1)
				}
				fmt.Fprintf(&b, "%s %s\n", marker, strings.ReplaceAll(it, "\n", " "))
			}
			b.WriteString("\n")
		case bkCode:
			fence := "```"
			for strings.Contains(blk.Text, fence) {
				fence += "`"
			}
			fmt.Fprintf(&b, "%s\n%s\n%s\n\n", fence, blk.Text, fence)
		case bkTable:
			b.WriteString("| " + strings.Join(mapStrings(blk.Head, mdCell), " | ") + " |\n")
			b.WriteString("|" + strings.Repeat("---|", len(blk.Head)) + "\n")
			for _, row := range blk.Rows {
				cells := make([]string, len(row))
				for i, c := range row {
					cells[i] = mdCell(c.Text)
					if c.Bold && cells[i] != "" {
						cells[i] = "**" + cells[i] + "**"
					}
				}
				b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
			}
			b.WriteString("\n")
		}
	}
	return []byte(b.String())
}

func mapStrings(in []string, f func(string) string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = f(s)
	}
	return out
}
