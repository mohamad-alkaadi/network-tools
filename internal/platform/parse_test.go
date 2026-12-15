package platform

import (
	"net/netip"
	"testing"
)

func TestParsePing(t *testing.T) {
	for _, c := range []struct {
		name, out string
		want      PingReply
	}{
		{"linux ok", "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n64 bytes from 1.1.1.1: icmp_seq=1 ttl=51 time=13.3 ms\n", PingReply{OK: true, RTT: 13.3, From: netip.MustParseAddr("1.1.1.1")}},
		{"linux ttl", "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\nFrom 10.0.0.1 icmp_seq=1 Time to live exceeded\n", PingReply{Hop: true, From: netip.MustParseAddr("10.0.0.1")}},
		{"linux toobig", "PING 1.1.1.1 (1.1.1.1) 1472(1500) bytes of data.\nping: local error: message too long, mtu=1492\n", PingReply{TooBig: true}},
		{"mac ttl", "PING 1.1.1.1 (1.1.1.1): 56 data bytes\n36 bytes from 192.168.1.1: Time to live exceeded\n", PingReply{Hop: true, From: netip.MustParseAddr("192.168.1.1")}},
		{"win ok", "\r\nPinging 1.1.1.1 with 32 bytes of data:\r\nReply from 1.1.1.1: bytes=32 time<1ms TTL=57\r\n", PingReply{OK: true, RTT: 1, From: netip.MustParseAddr("1.1.1.1")}},
		{"win german", "Ping wird ausgeführt für 1.1.1.1 mit 32 Bytes Daten:\r\nAntwort von 1.1.1.1: Bytes=32 Zeit=14ms TTL=57\r\n", PingReply{OK: true, RTT: 14, From: netip.MustParseAddr("1.1.1.1")}},
		{"win ttl", "Pinging 1.1.1.1 with 32 bytes of data:\r\nReply from 100.64.0.1: TTL expired in transit.\r\n\r\nPing statistics for 1.1.1.1:\r\n", PingReply{Hop: true, From: netip.MustParseAddr("100.64.0.1")}},
		{"win frag", "Pinging 1.1.1.1 with 1472 bytes of data:\r\nPacket needs to be fragmented but DF set.\r\n", PingReply{TooBig: true}},
		{"linux unreachable", "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\nFrom 192.168.1.5 icmp_seq=1 Destination Host Unreachable\n", PingReply{}},
		{"win unreachable", "Pinging 1.1.1.1 with 32 bytes of data:\r\nReply from 192.168.1.5: Destination host unreachable.\r\n", PingReply{}},
		{"win timeout", "Pinging 1.1.1.1 with 32 bytes of data:\r\nRequest timed out.\r\n\r\nPing statistics for 1.1.1.1:\r\n", PingReply{}},
	} {
		if got := parsePing(c.out, "1.1.1.1"); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestGateways(t *testing.T) {
	check := func(name string, got netip.Addr, want string) {
		if got.String() != want {
			t.Errorf("%s gateway = %v, want %s", name, got, want)
		}
	}
	check("linux", parseProcRoute("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\neth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\n"), "192.168.1.254")
	check("mac", parseRouteGet("   route to: default\ndestination: default\n    gateway: 192.168.0.1\n  interface: en0\n"), "192.168.0.1")
	check("windows", parseRoutePrint("Network Destination  Netmask  Gateway  Interface Metric\r\n          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     35\r\n"), "192.168.1.1")
}

func TestARP(t *testing.T) {
	for name, got := range map[string][]Neighbor{
		"linux": parseProcARP("IP address HW type Flags HW address Mask Device\n192.168.1.1 0x1 0x2 a8:ff:ba:d4:36:90 * wlan0\n192.168.1.9 0x1 0x0 00:00:00:00:00:00 * wlan0\n"),
		"mac":   parseARPa("? (192.168.1.1) at a8:ff:ba:d4:36:90 on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0\n"),
		"win":   parseARPa("Interface: 192.168.1.50 --- 0x5\r\n  Internet Address      Physical Address      Type\r\n  192.168.1.1           a8-ff-ba-d4-36-90     dynamic\r\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n"),
	} {
		if len(got) != 1 || got[0].IP != "192.168.1.1" || got[0].MAC != "a8:ff:ba:d4:36:90" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNmcliAndIw(t *testing.T) {
	w := parseNmcli("*:A8\\:FF\\:BA\\:D4\\:36\\:90:My\\:Net:120:5600 MHz:1170 Mbit/s:71:WPA2:(none):pair_ccmp group_ccmp psk:20 MHz:wlan0\n :00\\:11\\:22\\:33\\:44\\:55:Old:3:2422 MHz:54 Mbit/s:40:WPA1:pair_tkip psk:(none):20 MHz:wlan0\n :00\\:11\\:22\\:33\\:44\\:66::6:2437 MHz:54 Mbit/s:30::(none):(none):20 MHz:wlan0\n", "wlan0")
	if w.Current == nil || w.Current.SSID != "My:Net" || w.Current.Security != "wpa2" || w.Current.Width != 20 || w.Current.Channel != 120 {
		t.Fatalf("current = %+v", w.Current)
	}
	if len(w.Nearby) != 3 || w.Nearby[1].Security != "wpa" || w.Nearby[2].Security != "open" {
		t.Fatalf("nearby = %+v", w.Nearby)
	}
	n := Network{}
	parseIwLink("Connected to a8:ff:ba:d4:36:90 (on wlan0)\n\tSSID: X\n\tfreq: 5180.0\n\tsignal: -50 dBm\n\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI\n", &n)
	if n.Signal != -50 || n.Rate != 866.7 || n.Width != 80 || n.Channel != 36 {
		t.Fatalf("iw = %+v", n)
	}
}

func TestNetsh(t *testing.T) {
	iface := "\r\nThere is 1 interface on the system:\r\n\r\n    Name                   : Wi-Fi\r\n    State                  : connected\r\n    SSID                   : Home\r\n    BSSID                  : a8:ff:ba:d4:36:90\r\n    Radio type             : 802.11ax\r\n    Authentication         : WPA2-Personal\r\n    Cipher                 : CCMP\r\n    Channel                : 36\r\n    Receive rate (Mbps)    : 866.7\r\n    Transmit rate (Mbps)   : 780\r\n    Signal                 : 90%\r\n"
	nets := "SSID 1 : Home\r\n    Authentication          : WPA2-Personal\r\n    Encryption              : CCMP\r\n    BSSID 1                 : a8:ff:ba:d4:36:90\r\n         Signal             : 90%\r\n         Channel            : 36\r\nSSID 2 : Cafe\r\n    Authentication          : Open\r\n    Encryption              : None\r\n    BSSID 1                 : 00:11:22:33:44:55\r\n         Signal             : 20%\r\n         Channel            : 6\r\n"
	w := parseNetsh(iface, nets)
	if w.Current == nil || w.Current.Signal != -55 || w.Current.Rate != 780 || w.Current.Security != "wpa2" || w.Current.Channel != 36 || w.Current.SSID != "Home" {
		t.Fatalf("current = %+v", w.Current)
	}
	if len(w.Nearby) != 2 || w.Nearby[1].SSID != "Cafe" || w.Nearby[1].Security != "open" || w.Nearby[1].Channel != 6 {
		t.Fatalf("nearby = %+v", w.Nearby)
	}
}

func TestSystemProfiler(t *testing.T) {
	w, err := parseSystemProfiler([]byte(`{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0","spairport_current_network_information":{"_name":"Home","spairport_network_channel":"36 (5GHz, 80MHz)","spairport_security_mode":"spairport_security_mode_wpa2_personal","spairport_signal_noise":"-48 dBm / -90 dBm","spairport_network_rate":867},"spairport_airport_other_local_wireless_networks":[{"_name":"Other","spairport_network_channel":"6 (2GHz, 20MHz)","spairport_security_mode":"spairport_security_mode_none"}]}]}]}`), "en0")
	if err != nil || w.Current == nil || w.Current.Signal != -48 || w.Current.Width != 80 || w.Current.Channel != 36 || w.Current.Security != "wpa2" || w.Current.Rate != 867 {
		t.Fatalf("current = %+v %v", w.Current, err)
	}
	if len(w.Nearby) != 2 || w.Nearby[1].Security != "open" {
		t.Fatalf("nearby = %+v", w.Nearby)
	}
}

func TestWindowsAdaptersAndMacNetstat(t *testing.T) {
	a := parseAdapters([]byte(`[{"Name":"Ethernet","Speed":1000000000,"ReceivedPacketErrors":3,"OutboundPacketErrors":0,"ReceivedDiscardedPackets":1,"OutboundDiscardedPackets":0,"ReceivedBytes":10,"SentBytes":20}]`), "Ethernet")
	if a == nil || a.SpeedMbps != 1000 || a.RxErrors != 3 || a.TxBytes != 20 {
		t.Fatalf("adapter = %+v", a)
	}
	c, err := parseNetstatIB("Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\nen0 1500 <Link#4> a8:ff:ba:d4:36:90 100 2 3000 50 1 4000 0\n", "en0")
	if err != nil || c.RxErrors != 2 || c.TxErrors != 1 || c.RxBytes != 3000 || c.TxBytes != 4000 {
		t.Fatalf("netstat = %+v %v", c, err)
	}
	if parseMediaSpeed("\tmedia: autoselect (100baseTX <full-duplex>)\n") != 100 || parseMediaSpeed("media: autoselect (2500Base-T)") != 2500 {
		t.Fatal("media speed")
	}
}

// Linux already includes CRC errors in rx_errors.
func TestCountersDoNotCountCRCTwice(t *testing.T) {
	if n := (Counters{RxErrors: 5, CRC: 3, TxErrors: 1, TxDropped: 2}).Errors(); n != 8 {
		t.Fatalf("got %d, want 8", n)
	}
	if n := (Counters{CRC: 3}).Errors(); n != 3 { // a driver that reports only CRC
		t.Fatalf("got %d, want 3", n)
	}
}

func TestParsePingIPv6(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		want PingReply
	}{
		"linux reply": {"PING 2606:4700:4700::1111(2606:4700:4700::1111) 56 data bytes\n64 bytes from 2606:4700:4700::1111: icmp_seq=1 ttl=57 time=10.5 ms\n",
			PingReply{OK: true, RTT: 10.5, From: netip.MustParseAddr("2606:4700:4700::1111")}},
		"linux hop": {"PING x(x) 56 data bytes\nFrom 2001:db8::1 icmp_seq=1 Time exceeded: Hop limit\n",
			PingReply{Hop: true, From: netip.MustParseAddr("2001:db8::1")}},
		"linux too big": {"PING x(x) 1452 data bytes\nFrom 2001:db8::1 icmp_seq=1 Packet too big: mtu=1480\n", PingReply{TooBig: true}},
		"macos hop": {"PING6(56=40+8+8 bytes) 2001:db8::2 --> 2606:4700:4700::1111\n56 bytes from 2001:db8::1, Time exceeded\n",
			PingReply{Hop: true, From: netip.MustParseAddr("2001:db8::1")}},
		"windows reply": {"\r\nPinging 2606:4700:4700::1111 with 32 bytes of data:\r\nReply from 2606:4700:4700::1111: time=12ms \r\n",
			PingReply{OK: true, RTT: 12, From: netip.MustParseAddr("2606:4700:4700::1111")}},
	} {
		if got := parsePing(c.out, "2606:4700:4700::1111"); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}
