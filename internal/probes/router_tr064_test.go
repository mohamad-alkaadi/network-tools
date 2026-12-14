package probes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"netpulse/internal/model"
)

// fakeRouter serves a device description and answers SOAP actions from fields.
// An action that is not listed needs a login.
func fakeRouter(t *testing.T, services []string, actions map[string]string) *url.URL {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `<root><device><deviceList><device><serviceList>`)
			for _, s := range services {
				io.WriteString(w, `<service><serviceType>urn:dslforum-org:service:`+s+`:1</serviceType><controlURL>/ctl/`+s+`</controlURL></service>`)
			}
			io.WriteString(w, `</serviceList></device></deviceList></device></root>`)
			return
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("credentials sent to the router")
		}
		_, action, _ := strings.Cut(strings.Trim(r.Header.Get("SOAPAction"), `"`), "#")
		if !strings.HasPrefix(action, "Get") {
			t.Errorf("not a read-only action: %s", action)
		}
		body, _ := io.ReadAll(r.Body)
		if _, rest, ok := strings.Cut(string(body), "<NewIndex>"); ok {
			i, _, _ := strings.Cut(rest, "<")
			action += "#" + i
		}
		reply, ok := actions[action]
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `<s:Envelope><s:Body><u:R>`+reply+`</u:R></s:Body></s:Envelope>`)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/desc.xml")
	return u
}

var dslRouter = map[string]string{
	"GetCommonLinkProperties": `<NewWANAccessType>DSL</NewWANAccessType><NewLayer1DownstreamMaxBitRate>120000000</NewLayer1DownstreamMaxBitRate><NewLayer1UpstreamMaxBitRate>42000000</NewLayer1UpstreamMaxBitRate><NewPhysicalLinkStatus>Up</NewPhysicalLinkStatus>`,
	"GetInfo":                 `<NewDownstreamCurrRate>95000</NewDownstreamCurrRate><NewUpstreamCurrRate>37000</NewUpstreamCurrRate><NewDownstreamMaxRate>118000</NewDownstreamMaxRate><NewUpstreamMaxRate>41000</NewUpstreamMaxRate><NewUpTime>7200</NewUpTime>`,
	"GetTotalBytesReceived":   `<NewTotalBytesReceived>1000</NewTotalBytesReceived>`,
	"GetTotalBytesSent":       `<NewTotalBytesSent>2000</NewTotalBytesSent>`,
	"GetAddonInfos":           `<NewX_AVM_DE_TotalBytesReceived64>5000000000</NewX_AVM_DE_TotalBytesReceived64><NewX_AVM_DE_TotalBytesSent64>6000000000</NewX_AVM_DE_TotalBytesSent64>`,
	"GetHostNumberOfEntries":  `<NewHostNumberOfEntries>2</NewHostNumberOfEntries>`,
	"GetGenericHostEntry#0":   `<NewIPAddress>192.168.1.20</NewIPAddress><NewX_ACME_BytesReceived>111</NewX_ACME_BytesReceived><NewX_ACME_BytesSent>222</NewX_ACME_BytesSent>`,
	"GetGenericHostEntry#1":   `<NewIPAddress>not-an-address</NewIPAddress><NewX_ACME_BytesReceived>9</NewX_ACME_BytesReceived>`,
}

var allServices = []string{"WANCommonInterfaceConfig", "WANDSLInterfaceConfig", "DeviceInfo", "Hosts"}

func TestReadRouter(t *testing.T) {
	ri := readRouter(t.Context(), []*url.URL{fakeRouter(t, allServices, dslRouter)})
	want := routerInfo{LinkStatus: "Up", DSL: true, MaxDown: 118, MaxUp: 41, CurDown: 95, CurUp: 37,
		Uptime: 2 * time.Hour, Rx: 5000000000, Tx: 6000000000, HaveTotals: true, Wide: true}
	hosts := ri.Hosts
	ri.Hosts = nil
	if ri.LinkStatus != want.LinkStatus || ri.DSL != want.DSL || ri.MaxDown != want.MaxDown ||
		ri.MaxUp != want.MaxUp || ri.CurDown != want.CurDown || ri.CurUp != want.CurUp || ri.Uptime != want.Uptime ||
		ri.Rx != want.Rx || ri.Tx != want.Tx || !ri.HaveTotals || !ri.Wide {
		t.Errorf("got %+v", ri)
	}
	if len(hosts) != 1 || hosts["192.168.1.20"] != (hostBytes{111, 222}) {
		t.Errorf("hosts %v", hosts)
	}
}

func TestReadRouterFallsBack(t *testing.T) {
	// A plain IGD: link and 32-bit totals only; everything else needs a login.
	basic := map[string]string{}
	for _, k := range []string{"GetCommonLinkProperties", "GetTotalBytesReceived", "GetTotalBytesSent"} {
		basic[k] = dslRouter[k]
	}
	ri := readRouter(t.Context(), []*url.URL{fakeRouter(t, allServices, basic)})
	if ri.DSL || ri.CurDown != 0 || ri.MaxDown != 120 || ri.Rx != 1000 || ri.Tx != 2000 || ri.Wide || ri.Uptime != 0 || len(ri.Hosts) != 0 {
		t.Errorf("plain IGD: %+v", ri)
	}
	if ri := readRouter(t.Context(), []*url.URL{fakeRouter(t, allServices, nil)}); ri.found() {
		t.Errorf("locked router reported %+v", ri)
	}
	if ri := readRouter(t.Context(), nil); ri.found() {
		t.Errorf("no router reported %+v", ri)
	}
}

func TestReadRouterCapsAndTimeouts(t *testing.T) {
	huge := map[string]string{"GetCommonLinkProperties": "<Padding>" + strings.Repeat("x", 64<<10) + "</Padding>" + dslRouter["GetCommonLinkProperties"]}
	if ri := readRouter(t.Context(), []*url.URL{fakeRouter(t, allServices, huge)}); ri.found() {
		t.Errorf("read past 64 KB: %+v", ri)
	}
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	u, _ := url.Parse(slow.URL)
	start := time.Now()
	if ri := readRouter(t.Context(), []*url.URL{u}); ri.found() || time.Since(start) > 2500*time.Millisecond {
		t.Errorf("slow router: %v %+v", time.Since(start), ri)
	}
}

func TestControlURLMustStayOnRouter(t *testing.T) {
	base, _ := url.Parse("http://192.168.1.1:49000/tr64desc.xml")
	d := upnpDevice{}
	d.Services = append(d.Services, struct {
		Type    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	}{"urn:dslforum-org:service:Hosts:1", "http://192.168.1.99/steal"})
	svc := map[string]service{}
	d.services(base, svc)
	if len(svc) != 0 {
		t.Errorf("accepted %v", svc)
	}
}

func TestRouterSections(t *testing.T) {
	ri := routerInfo{LinkStatus: "Down", DSL: true, MaxDown: 118, MaxUp: 41, CurDown: 95, CurUp: 37, Uptime: 48 * time.Hour,
		Rx: 5e9, Tx: 6e9, HaveTotals: true, Wide: true, Hosts: map[string]hostBytes{"192.168.1.20": {1.5e9, 2e6}}}
	var wan model.Section
	ri.addWAN(&wan, false)
	got := map[string]string{}
	for _, m := range wan.Metrics {
		got[m.ID] = m.Token + "|" + m.Display
	}
	for id, want := range map[string]string{
		"wan.link_status": "down|Down", "wan.sync_down": "|95 Mbps", "wan.sync_up": "|37 Mbps", "wan.max_down": "|118 Mbps",
		"wan.max_up": "|41 Mbps", "wan.router_uptime": "|2.0 days", "wan.total_down": "|5.00 GB", "wan.total_up": "|6.00 GB",
	} {
		if got[id] != want {
			t.Errorf("%s = %q, want %q", id, got[id], want)
		}
	}
	// The internet answers, so "down" cannot be right and must not raise an alarm.
	var online model.Section
	ri.addWAN(&online, true)
	for _, m := range online.Metrics {
		if m.ID == "wan.link_status" {
			t.Errorf("graded a contradicted reading: %+v", m)
		}
	}
	if len(online.Notes) == 0 {
		t.Error("contradiction not mentioned")
	}
	dev := model.Section{Tables: []model.Table{{Columns: []string{"IP", "Name"}, Rows: [][]string{{"192.168.1.20", "tv"}, {"192.168.1.21", "pc"}}}}}
	ri.addDevices(&dev)
	tb := dev.Tables[0]
	if len(tb.Columns) != 4 || strings.Join(tb.Rows[0], ",") != "192.168.1.20,tv,1.50 GB,2.0 MB" || strings.Join(tb.Rows[1], ",") != "192.168.1.21,pc,-,-" {
		t.Errorf("%v %v", tb.Columns, tb.Rows)
	}
	if len(dev.Metrics) != 2 {
		t.Errorf("device totals %v", dev.Metrics)
	}
	// Nothing known: nothing added.
	var empty model.Section
	routerInfo{}.addWAN(&empty, false)
	routerInfo{}.addDevices(&empty)
	if len(empty.Metrics)+len(empty.Tables) != 0 {
		t.Errorf("invented %+v", empty)
	}
}

func TestDSLSyncIdentifiesTheMedium(t *testing.T) {
	if m, _ := classifyMedium(wanSignals{DSL: true, ISP: "Example Cable"}); m != "dsl" {
		t.Errorf("medium = %q", m)
	}
}
