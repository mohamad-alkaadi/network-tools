package report

import (
	"time"

	"netpulse/internal/bench"
	"netpulse/internal/model"
)

// timeline draws the 24-hour stability bar: unmonitored time grey, monitored
// green, latency spikes amber and outages red.
func (d *doc) timeline(t *model.Timeline) {
	span := t.To.Sub(t.From)
	if span <= 0 {
		return
	}
	const h = 9.0
	d.room(30)
	d.para("24-hour stability", "B", 10, ink)
	y := d.GetY() + 1
	bar := func(from, to time.Time, least float64, c rgb) {
		x := func(v time.Time) float64 {
			return width * min(1, max(0, float64(v.Sub(t.From))/float64(span)))
		}
		a := x(from)
		w := max(x(to)-a, least)
		a = min(a, width-w)
		d.SetFillColor(c.r, c.g, c.b)
		d.Rect(margin+a, y, w, h, "F")
	}
	bar(t.From, t.To, width, line)
	for _, p := range t.Watched {
		bar(p.Start, p.End, 0.3, colors[bench.Good])
	}
	for _, p := range t.Spikes {
		bar(p.Start, p.End, 0.7, colors[bench.Fair])
	}
	for _, o := range t.Outages {
		end := o.End
		if end.IsZero() {
			end = t.To
		}
		bar(o.Start, end, 1, colors[bench.Bad])
	}
	d.SetY(y + h + 0.5)
	d.font("", 7.5, muted)
	d.SetX(margin)
	for i := range 4 {
		d.CellFormat(width/4, 4, t.From.Add(time.Duration(i)*span/4).Format("Mon 15:04"), "", 0, "L", false, 0, "")
	}
	d.SetXY(margin+width-30, d.GetY())
	d.CellFormat(30, 4, t.To.Format("Mon 15:04"), "", 1, "R", false, 0, "")
	d.para("Green: monitored and stable. Amber: latency spike. Red: outage. Grey: not monitored.", "", 8, muted)
	d.Ln(2)
}
