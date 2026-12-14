package bench

import "testing"

func TestDictionaryComplete(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range SectionKeys {
		f := d.Features[key]
		if f.Title == "" || f.What == "" || f.Why == "" || f.Improve == "" {
			t.Errorf("feature %s incomplete", key)
		}
	}
	for id, m := range d.Metrics {
		if m.Label == "" || m.What == "" || m.Why == "" || len(m.Fix) == 0 || m.FixTitle == "" {
			t.Errorf("metric %s: missing text", id)
		}
		if _, ok := d.Features[m.Section]; !ok {
			t.Errorf("metric %s: unknown section %q", id, m.Section)
		}
		for medium, th := range m.Thresholds {
			switch m.Direction {
			case "higher":
				if th.Good[0] < th.Fair[0] {
					t.Errorf("%s/%s: good below fair", id, medium)
				}
			case "lower":
				if th.Good[0] > th.Fair[0] {
					t.Errorf("%s/%s: good above fair", id, medium)
				}
			case "range":
				if th.Good[0] < th.Fair[0] || th.Good[1] > th.Fair[1] {
					t.Errorf("%s/%s: good range outside fair range", id, medium)
				}
			}
		}
	}
}

func TestEval(t *testing.T) {
	d, _ := Load()
	for _, c := range []struct {
		id, medium string
		n          float64
		token      string
		want       string
	}{
		{"speed.download", "fiber", 940, "", Good},
		{"speed.download", "fiber", 94, "", Bad},
		{"speed.download", "dsl", 60, "", Good},
		{"speed.idle_ping", "wireless", 45, "", Good},
		{"speed.idle_ping", "fiber", 45, "", Bad},
		{"wifi.rssi", "", -50, "", Good},
		{"wifi.rssi", "", -75, "", Bad},
		{"wan.ds_power", "coax", 0, "", Good},
		{"wan.ds_power", "coax", -20, "", Bad},
		{"wan.ds_power", "coax", 10, "", Fair},
		{"wifi.encryption", "", 0, "wpa3", Good},
		{"wifi.encryption", "", 0, "open", Bad},
		{"cable.link_speed", "", 1000, "", Good},
		{"cable.link_speed", "", 100, "", Fair},
		{"cable.link_speed", "", 10, "", Bad},
		{"nope", "", 1, "", Info},
	} {
		if got, _ := d.Eval(c.id, c.medium, c.n, c.token); got != c.want {
			t.Errorf("Eval(%s,%s,%v,%q) = %s, want %s", c.id, c.medium, c.n, c.token, got, c.want)
		}
	}
	if _, r := d.Eval("speed.download", "fiber", 500, ""); r == "" {
		t.Error("no normal-range text")
	}
}
