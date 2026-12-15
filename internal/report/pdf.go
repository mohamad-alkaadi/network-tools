// Package report renders scans as PDF documents with no external programs.
package report

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"

	"netpulse/internal/bench"
	"netpulse/internal/engine"
	"netpulse/internal/model"
)

// Version is the application version printed in the footer.
var Version = "1.1.0"

// Options selects what goes into a report.
type Options struct {
	Sections []string // nil means all
	Redact   bool
	Family   bool           // verdict, fixes and metric tables only
	Compare  []engine.Delta // before/after results, if any
	plain    bool           // uncompressed, for tests
}

// ParseSections validates a ?sections= value.
func ParseSections(q string) ([]string, error) {
	if q == "" || q == "all" {
		return slices.Clone(bench.SectionKeys), nil
	}
	var out []string
	for _, k := range strings.Split(q, ",") {
		if k == "isp" {
			k = "transit_interception"
		}
		if !slices.Contains(bench.SectionKeys, k) {
			return nil, errors.New("unknown report section")
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out, nil
}

// Filename names a download after its scope and date.
func Filename(sections []string, t time.Time) string {
	scope := "custom"
	switch {
	case len(sections) == len(bench.SectionKeys):
		scope = "full"
	case len(sections) == 1:
		scope = sections[0]
	}
	return fmt.Sprintf("netpulse-report-%s-%s.pdf", scope, t.Format("2006-01-02"))
}

type rgb struct{ r, g, b int }

var (
	ink    = rgb{28, 33, 40}
	muted  = rgb{100, 110, 122}
	line   = rgb{214, 219, 226}
	shade  = rgb{243, 245, 248}
	colors = map[string]rgb{bench.Good: {16, 122, 87}, bench.Fair: {176, 108, 0}, bench.Bad: {194, 52, 40}, bench.Info: muted,
		model.Normal: {16, 122, 87}, model.Review: {176, 108, 0}, model.Suspicious: {194, 52, 40},
		engine.Healthy: {16, 122, 87}, engine.Attention: {176, 108, 0}, engine.Problem: {194, 52, 40}}
)

const (
	margin = 15.0
	width  = 210 - 2*margin
	bottom = 297 - 18.0
)

type doc struct {
	*fpdf.Fpdf
	tr func(string) string // UTF-8 to the core font code page
}

func (d *doc) font(style string, size float64, c rgb) {
	d.SetFont("Helvetica", style, size)
	d.SetTextColor(c.r, c.g, c.b)
}

func (d *doc) room(h float64) {
	if d.GetY()+h > bottom {
		d.AddPage()
	}
}

func (d *doc) para(text, style string, size float64, c rgb) {
	d.font(style, size, c)
	d.SetX(margin)
	d.MultiCell(width, size*0.48, d.tr(text), "", "L", false)
}

func (d *doc) heading(text string) {
	d.room(24)
	d.Ln(5)
	d.para(text, "B", 13, ink)
	d.SetDrawColor(line.r, line.g, line.b)
	d.Line(margin, d.GetY()+1, margin+width, d.GetY()+1)
	d.Ln(3)
}

// table draws rows with wrapped cells, repeating the header on new pages.
// status is the index of a column to colour, or -1.
func (d *doc) table(widths []float64, head []string, rows [][]string, status int) {
	const lh = 4.2
	draw := func(cells []string, header bool) {
		style, fill := "", false
		if header {
			style, fill = "B", true
		}
		d.font(style, 8.5, ink)
		lines := make([][]string, len(widths))
		n := 1
		for i := range widths {
			text := ""
			if i < len(cells) {
				text = cells[i]
			}
			if r := []rune(text); len(r) > 300 {
				text = string(r[:300]) + "..."
			}
			for _, l := range d.SplitLines([]byte(d.tr(text)), widths[i]) {
				lines[i] = append(lines[i], string(l))
			}
			n = max(n, len(lines[i]))
		}
		h := float64(n)*lh + 1.6
		x, y := margin, d.GetY()
		if fill {
			d.SetFillColor(shade.r, shade.g, shade.b)
			d.Rect(x, y, width, h, "F")
		}
		for i, w := range widths {
			if i == status && !header && i < len(cells) {
				k := strings.ToLower(cells[i])
				switch {
				case k == "unsafe":
					k = bench.Bad
				case strings.HasPrefix(k, "review /"):
					k = model.Review
				}
				if c, ok := colors[k]; ok {
					d.font("B", 8.5, c)
				}
			} else {
				d.font(style, 8.5, ink)
			}
			for j, l := range lines[i] {
				d.SetXY(x, y+0.8+float64(j)*lh)
				d.CellFormat(w, lh, l, "", 0, "L", false, 0, "")
			}
			x += w
		}
		d.SetDrawColor(line.r, line.g, line.b)
		d.Line(margin, y+h, margin+width, y+h)
		d.SetXY(margin, y+h)
	}
	height := func(cells []string) float64 {
		d.font("", 8.5, ink)
		n := 1
		for i := range widths {
			if i < len(cells) {
				n = max(n, len(d.SplitLines([]byte(d.tr(cells[i])), widths[i])))
			}
		}
		return float64(min(n, 12))*lh + 1.6
	}
	d.room(16)
	draw(head, true)
	for _, r := range rows {
		if d.GetY()+height(r) > bottom {
			d.AddPage()
			draw(head, true)
		}
		draw(r, false)
	}
	d.Ln(2)
}

// columnWidths gives short columns the room their text needs and shares the
// rest of the page among the long ones.
func columnWidths(t model.Table) []float64 {
	const short, perRune, pad = 14, 1.75, 3.0
	w := make([]float64, len(t.Columns))
	var fixed, flexible float64
	long := make([]bool, len(w))
	for i, c := range t.Columns {
		longest := len([]rune(c))
		for _, r := range t.Rows {
			if i < len(r) {
				longest = max(longest, len([]rune(r[i])))
			}
		}
		if long[i] = longest > short; long[i] {
			w[i] = float64(min(longest, 40))
			flexible += w[i]
		} else {
			w[i] = float64(max(longest, 4))*perRune + pad
			fixed += w[i]
		}
	}
	// With no long column, or too little room left, everything scales.
	rest := width - fixed
	all := flexible == 0 || rest < width/4
	for i := range w {
		switch {
		case all:
			w[i] *= width / (fixed + flexible)
		case long[i]:
			w[i] *= rest / flexible
		}
	}
	return w
}

// Build writes the report for s to w.
func Build(w io.Writer, s *model.Scan, o Options) error {
	if o.Sections == nil {
		o.Sections = slices.Clone(bench.SectionKeys)
	}
	if o.Redact {
		var err error
		if s, o.Compare, err = redact(s, o.Compare); err != nil {
			return err
		}
	}
	dict, err := bench.Load()
	if err != nil {
		return err
	}
	pdf := fpdf.New("P", "mm", "A4", "")
	d := &doc{Fpdf: pdf, tr: pdf.UnicodeTranslatorFromDescriptor("")}
	d.SetCompression(!o.plain)
	d.SetMargins(margin, margin, margin)
	d.SetAutoPageBreak(false, 0)
	d.SetCellMargin(1.2)
	d.AliasNbPages("")
	d.SetFooterFunc(func() {
		d.SetY(-12)
		d.font("", 7.5, muted)
		d.CellFormat(width/2, 4, fmt.Sprintf("NetPulse %s - rule engine %s / benchmarks %s", Version, engine.Version, dict.Version), "", 0, "L", false, 0, "")
		d.CellFormat(width/2, 4, fmt.Sprintf("Page %d of {nb}", d.PageNo()), "", 0, "R", false, 0, "")
	})
	d.AddPage()

	scope := "Custom: "
	var titles []string
	for _, k := range o.Sections {
		titles = append(titles, dict.Features[k].Title)
	}
	switch {
	case len(o.Sections) == len(bench.SectionKeys):
		scope = "Full Scan"
	case len(o.Sections) == 1:
		scope = "Focused Section: " + titles[0]
	default:
		scope += strings.Join(titles, ", ")
	}
	d.para("NetPulse Network Assessment Report", "B", 18, ink)
	d.Ln(1)
	d.para(scope, "B", 10, muted)
	d.Ln(3)
	e := s.Env
	or := func(v string) string {
		if v == "" {
			return "unknown"
		}
		return v
	}
	d.table([]float64{35, 55, 35, 55}, []string{"Scan time", s.Time.Format("2006-01-02 15:04 MST"), "System", e.OS + " / " + e.Arch},
		[][]string{
			{"Interface", or(e.LinkType) + " " + e.Interface, "Connection type", or(e.Medium)},
			{"Gateway", or(e.Gateway), "Local address", or(e.LocalIP)},
			{"Public address", or(e.PublicIP), "Provider", fmt.Sprintf("AS%d %s", e.ASN, or(e.ISP))},
		}, -1)

	issues := slices.DeleteFunc(slices.Clone(s.Issues), func(i model.Issue) bool { return !slices.Contains(o.Sections, i.Section) })
	verdict := s.Verdict
	if len(o.Sections) < len(bench.SectionKeys) {
		verdict = verdictFor(s, o.Sections, issues)
	}
	c := colors[verdict]
	d.room(14)
	d.Ln(2)
	d.SetFillColor(c.r, c.g, c.b)
	d.font("B", 14, rgb{255, 255, 255})
	d.SetX(margin)
	d.CellFormat(width, 11, "  "+verdict, "", 1, "L", true, 0, "")

	d.heading("What to fix first")
	if len(issues) == 0 {
		d.para("No problems were found in the checks that ran.", "", 10, ink)
	}
	for i, is := range issues {
		d.room(16 + float64(len(is.Steps))*5)
		d.para(fmt.Sprintf("%d. %s", i+1, is.Title), "B", 10.5, colors[is.Severity])
		d.para(is.Detail, "", 9, muted)
		for _, step := range is.Steps {
			d.para("   - "+step, "", 9.5, ink)
		}
		d.Ln(2)
	}

	for _, key := range o.Sections {
		sec := s.Section(key)
		if sec == nil {
			if len(o.Sections) == 1 {
				d.heading(dict.Features[key].Title)
				d.para("This check has not been run yet.", "", 10, muted)
			}
			continue
		}
		d.heading(dict.Features[key].Title)
		if sec.Timeline != nil {
			d.timeline(sec.Timeline)
		}
		var rows [][]string
		for _, m := range sec.Metrics {
			status := strings.ToUpper(m.Status)
			if m.Status == bench.Info || m.Status == "" {
				status = "-"
			}
			rows = append(rows, []string{m.Label, m.Display, or2(m.Normal, "-"), status})
		}
		if len(rows) > 0 {
			d.table([]float64{60, 45, 55, 20}, []string{"Metric", "Measured", "Healthy range", "Status"}, rows, 3)
		}
		for _, n := range sec.Notes {
			d.para(n, "", 9, ink)
		}
		for _, n := range sec.Skipped {
			d.para("Not checked: "+n, "I", 9, muted)
		}
		if o.Family {
			continue
		}
		for _, t := range sec.Tables {
			if len(t.Columns) == 0 || len(t.Rows) == 0 {
				continue
			}
			d.room(22)
			d.Ln(1)
			d.para("Technical evidence: "+t.Title, "B", 9.5, muted)
			status := slices.Index(t.Columns, "Safety")
			if status < 0 {
				status = slices.Index(t.Columns, "Verdict")
			}
			d.table(columnWidths(t), t.Columns, t.Rows, status)
		}
	}

	var changes [][]string
	for _, x := range o.Compare {
		if slices.Contains(o.Sections, x.Section) && x.Before != x.After {
			changes = append(changes, []string{x.Label, x.Before, x.After, x.Change})
		}
	}
	if len(changes) > 0 {
		d.heading("Before vs. after")
		d.table([]float64{65, 45, 45, 25}, []string{"Metric", "Before", "After", "Change"}, changes, -1)
	}
	return d.Output(w)
}

func or2(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// verdictFor judges only the exported sections.
func verdictFor(s *model.Scan, sections []string, issues []model.Issue) string {
	part := &model.Scan{Env: s.Env}
	for _, sec := range s.Sections {
		if slices.Contains(sections, sec.Key) {
			sec.Metrics = slices.Clone(sec.Metrics)
			part.Sections = append(part.Sections, sec)
		}
	}
	if engine.Evaluate(part) != nil {
		return s.Verdict
	}
	return part.Verdict
}
