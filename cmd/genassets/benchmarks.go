package main

import (
	"encoding/json"
	"strings"

	"netpulse/internal/bench"
)

type th = map[string]bench.Threshold

// limits builds a threshold set from "medium", good, fair triples after the default pair.
func limits(good, fair float64, per ...any) th {
	t := th{"default": {Good: []float64{good}, Fair: []float64{fair}}}
	for i := 0; i+2 < len(per); i += 3 {
		t[per[i].(string)] = bench.Threshold{Good: []float64{float64(per[i+1].(int))}, Fair: []float64{float64(per[i+2].(int))}}
	}
	return t
}

func band(gMin, gMax, fMin, fMax float64) th {
	return th{"default": {Good: []float64{gMin, gMax}, Fair: []float64{fMin, fMax}}}
}

func values(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, " ")
}

func benchmarksJSON() ([]byte, error) {
	d := bench.Dictionary{Version: "1.2", Metrics: map[string]bench.Metric{}, Features: features,
		HostRules: hostRules, HostParams: hostParams}
	// fix is "title|step|step...".
	add := func(id, section, label, unit, dir string, weight int, t th, what, why, fix string) {
		f := strings.Split(fix, "|")
		d.Metrics[id] = bench.Metric{Section: section, Label: label, Unit: unit, Direction: dir, Weight: weight,
			Thresholds: t, What: what, Why: why, FixTitle: f[0], Fix: f[1:]}
	}
	enum := func(id, section, label string, weight int, good, fair, normal, what, why, fix string) {
		add(id, section, label, "", "enum", weight, nil, what, why, fix)
		m := d.Metrics[id]
		m.GoodValues, m.FairValues, m.Normal = values(good), values(fair), normal
		d.Metrics[id] = m
	}
	num := func(id, section, label, unit, dir string, weight int, t th, what, why, fix string) {
		add(id, section, label, unit, dir, weight, t, what, why, fix)
	}

	num("speed.download", "speed", "Download speed", "Mbps", "higher", 2, limits(100, 25, "fiber", 300, 100, "coax", 200, 75, "dsl", 40, 15, "wireless", 100, 25),
		"How fast data arrives from the internet.", "It limits streaming quality, game and app downloads and how many people can be online at once.",
		"Get the download speed you pay for|Test again with a cable plugged straight into the router|Restart the modem and router|Compare with your plan and send the PDF report to your provider if it is far below")
	num("speed.upload", "speed", "Upload speed", "Mbps", "higher", 2, limits(20, 5, "fiber", 200, 50, "coax", 15, 5, "dsl", 10, 2, "wireless", 15, 4),
		"How fast data leaves your home.", "Video calls, cloud backup and sending photos depend on it.",
		"Improve upload speed|Pause cloud backups and test again|Test with a cable instead of Wi-Fi|Ask your provider whether your plan or line limits upload")
	num("speed.idle_ping", "speed", "Ping (idle)", "ms", "lower", 1, limits(30, 80, "fiber", 15, 40, "coax", 30, 60, "dsl", 40, 80, "wireless", 60, 120),
		"Time for a small message to reach the internet and return.", "Lower ping makes browsing, calls and games feel instant.",
		"Lower your ping|Use a cable for games and calls|Restart the router|Ask your provider about routing if it stays high")
	num("speed.jitter", "speed", "Ping jitter", "ms", "lower", 1, limits(5, 20, "wireless", 15, 40),
		"How much the ping varies from one moment to the next.", "Uneven timing causes choppy voice and rubber-banding in games.",
		"Steady your connection|Move closer to the router or use a cable|Stop large downloads while calling")
	num("speed.bufferbloat", "speed", "Added delay under load", "ms", "lower", 2, limits(30, 150),
		"How much slower the connection responds while it is busy (graded A+ to F).", "A high value makes calls freeze whenever someone else downloads or uploads.",
		"Stop downloads from freezing calls|Turn on Smart Queue Management (SQM, fq_codel or CAKE) in the router|Set the router's limits to about 90% of your measured speeds|Consider a router that supports SQM")

	num("hop.router_loss", "multihop", "Router packet loss", "%", "lower", 3, limits(0, 2),
		"Messages lost between this device and your own router.", "Loss here means the problem is inside your home: Wi-Fi or cabling.",
		"Fix the link between this device and the router|Move closer to the router or connect a cable|Replace the Ethernet cable|Restart the router")
	num("hop.router_rtt", "multihop", "Router response time", "ms", "lower", 2, limits(5, 20),
		"Delay between this device and your router.", "A slow first hop usually means weak or crowded Wi-Fi.",
		"Improve the Wi-Fi link|Move closer to the router|Switch to the 5 GHz or 6 GHz network|Use a cable")
	num("hop.modem_loss", "multihop", "Modem / ONT packet loss", "%", "lower", 3, limits(0, 2),
		"Messages lost at the box that connects your router to the provider.", "Loss here points to the modem or the cable between it and the router.",
		"Check the modem|Reseat the cable between modem and router|Power the modem off for one minute|Ask your provider to replace it if it keeps happening")
	num("hop.isp_loss", "multihop", "Provider packet loss", "%", "lower", 3, limits(1, 3),
		"Messages lost at your provider's first router.", "If your home is clean and this hop loses data, the fault is on the provider's line.",
		"Report a line fault to your provider|Download the PDF report with the hop table|Tell the provider the loss starts at their first hop, not in your home|Turn on the watchdog to record when it happens")
	num("hop.isp_rtt", "multihop", "Provider response time", "ms", "lower", 1, limits(30, 70, "fiber", 10, 25, "coax", 30, 60, "dsl", 40, 75, "wireless", 60, 120),
		"Delay to your provider's first router.", "High delay here affects everything you do online.",
		"Ask about line latency|Test at different times of day|Send your provider the report")
	num("hop.internet_loss", "multihop", "Internet packet loss", "%", "lower", 3, limits(1, 3),
		"Messages lost on the way to well-known public servers.", "Loss causes stalls, dropped calls and failed page loads.",
		"Find where the loss starts|Read the hop-by-hop table: the first hop with loss is the culprit|Run the watchdog for 24 hours|Send the report to your provider")
	num("hop.internet_rtt", "multihop", "Internet response time", "ms", "lower", 1, limits(40, 100, "fiber", 20, 50, "wireless", 80, 150),
		"Delay to well-known public servers.", "It sets how responsive websites and games feel.",
		"Reduce internet latency|Use a cable|Stop background downloads")

	enum("wan.link_status", "wan", "Router's internet line", 3, "up", "", "Up (the line is connected)",
		"Whether the router sees a live connection on its internet port or line.", "If it is down, nothing in the home can reach the internet.",
		"Restore the internet line|Check the cable from the wall to the router or modem|Power the modem and router off for one minute|Contact your provider if it stays down")
	num("wan.ds_power", "wan", "Downstream signal power", "dBmV", "range", 3, band(-7, 7, -15, 15),
		"Signal level the cable modem receives.", "Levels outside the range cause dropouts and slow speeds.",
		"Fix the cable signal level|Tighten every coax connector by hand|Remove unused splitters|Ask your cable provider for a technician visit")
	num("wan.us_power", "wan", "Upstream signal power", "dBmV", "range", 3, band(35, 50, 30, 53),
		"How hard the modem must transmit to be heard.", "A modem shouting at its limit will disconnect.",
		"Fix the upstream signal|Remove splitters between the wall and modem|Check the coax for damage or sharp bends|Ask for a technician visit")
	num("wan.snr", "wan", "Line signal-to-noise", "dB", "higher", 3, limits(35, 30, "dsl", 9, 6),
		"How clean the signal on the access line is.", "Noise forces retransmissions and resyncs.",
		"Reduce line noise|Remove extension leads and unfiltered phones (DSL) or splitters (cable)|Ask your provider to test the line")
	num("wan.uncorrectables", "wan", "Uncorrectable codewords", "", "lower", 2, limits(100, 10000),
		"Data blocks the modem could not repair since it restarted.", "A growing count means a damaged or noisy line.",
		"Have the line checked|Restart the modem and note whether the count climbs again|Send the report to your provider")
	num("wan.optical_rx", "wan", "Fiber optical power", "dBm", "range", 3, band(-25, -8, -27, -7),
		"Light level arriving at the fiber terminal.", "Too little or too much light causes errors and outages.",
		"Fix the fiber light level|Never bend the fiber tightly|Check that the green connector clicks in fully|Ask your provider to inspect it")
	enum("wan.cgnat", "wan", "Carrier-grade NAT", 1, "no", "yes", "No (you have your own public address)",
		"Whether your provider shares one public address among many homes.", "It can block port forwarding, some games and remote access.",
		"Ask for a public address|Ask your provider for a public or static IP|Use IPv6 or a relay service for remote access")
	enum("wan.double_nat", "wan", "Double NAT", 2, "no", "", "No (one router translating)",
		"Whether two routers are both translating addresses.", "It breaks games, voice chat and device discovery.",
		"Remove the second layer of routing|Put the provider's box into bridge mode, or your own router into access-point mode")
	num("wan.router_uptime", "wan", "Router uptime", "days", "lower", 1, limits(30, 90),
		"Time since the router last restarted.", "Long uptimes can leave memory leaks and stale connections.",
		"Restart the router|Unplug it for 30 seconds|Install any firmware update")

	num("wifi.rssi", "wifi", "Wi-Fi signal", "dBm", "higher", 3, limits(-60, -67),
		"Strength of the Wi-Fi signal here. Closer to zero is stronger.", "Below -67 dBm, video calls stutter and speeds collapse.",
		"Strengthen the Wi-Fi signal|Move the router to a central, high, open spot|Add a mesh node or wired access point near this room|Use the room test to find dead spots")
	enum("wifi.channel", "wifi", "Wi-Fi channel choice", 1, "ok", "", "1, 6 or 11 on 2.4 GHz",
		"Whether your network sits on a non-overlapping channel.", "Overlapping channels interfere with neighbours and each other.",
		"Change the Wi-Fi channel|Open the router's wireless settings|On 2.4 GHz pick channel 1, 6 or 11, whichever has the fewest neighbours")
	num("wifi.congestion", "wifi", "Networks sharing your channel", "", "lower", 1, limits(3, 7),
		"Neighbouring networks competing for the same airtime.", "They take turns, so each one slows the others.",
		"Escape a crowded channel|Prefer the 5 GHz or 6 GHz network|Pick the emptiest channel in the report table")
	num("wifi.width", "wifi", "Channel width", "MHz", "higher", 1, limits(80, 40),
		"Width of the 5/6 GHz channel in use.", "A 20 MHz channel caps speed at a fraction of what the radio can do.",
		"Widen the 5 GHz channel|Set channel width to 80 MHz in the router settings")
	num("wifi.link_rate", "wifi", "Wi-Fi link rate", "Mbps", "higher", 1, limits(300, 100),
		"Negotiated radio speed between this device and the access point.", "Real speed is usually about half of this.",
		"Raise the link rate|Move closer to the access point|Connect to 5 GHz or 6 GHz|Check whether the device only supports old Wi-Fi")
	enum("wifi.encryption", "wifi", "Wi-Fi security", 3, "wpa3 wpa2", "wpa wpa-mixed", "WPA2 (AES) or WPA3",
		"The encryption protecting your Wi-Fi.", "Open and WEP networks can be read or broken into within minutes. WPA1 and TKIP are outdated, weaker and cap speed.",
		"Secure the Wi-Fi network|Open the router's settings page: type the Gateway address from this report into a browser and sign in (the password is often on the router's label)|Under Wireless or Wi-Fi security choose WPA2-Personal (AES) or WPA3, not WEP, WPA, TKIP or a mixed WPA/WPA2 mode|Set a long new passphrase, save, then reconnect each device|If a very old device can no longer connect, replace it rather than weakening the router")
	enum("wifi.wps", "wifi", "WPS (Wi-Fi Protected Setup)", 3, "off", "on", "Off",
		"A shortcut that lets devices join with a button or an 8-digit PIN instead of the password.", "The WPS PIN can be guessed, which gives away your Wi-Fi password however strong it is.",
		"Turn off WPS|Open the router's settings page: type the Gateway address from this report into a browser and sign in|Find WPS, usually under Wireless or Wi-Fi settings, switch it off and save|Connect new devices with the Wi-Fi password instead")

	num("cable.link_speed", "cable", "Wired link speed", "Mbps", "higher", 3, limits(1000, 100),
		"Speed the network port negotiated with the other end of the cable.", "100 Mbps on a gigabit port usually means a broken wire pair or bad plug.",
		"Restore gigabit on the wired link|Try a different Cat5e or better cable|Reseat both plugs and try another router port|If it is an in-wall run, have the wall jack re-terminated: all 8 wires must connect")
	num("cable.nic_errors", "cable", "Network card errors", "", "lower", 2, limits(0, 100),
		"Damaged or dropped frames counted by this computer's network card.", "Errors point to a bad cable, plug or port.",
		"Stop cable errors|Replace the patch cable|Try another port|Keep network cable away from power cable")
	num("cable.throughput_down", "cable", "Wall port speed (receive)", "Mbps", "higher", 3, limits(700, 80),
		"Measured speed from the other laptop through your wiring.", "It shows what the wall run really delivers.",
		"Improve the wired run|Check that both laptops negotiated 1000 Mbps|Re-terminate the wall jacks|Bypass any old switch")
	num("cable.throughput_up", "cable", "Wall port speed (send)", "Mbps", "higher", 3, limits(700, 80),
		"Measured speed to the other laptop through your wiring.", "A large difference between directions suggests a damaged pair.",
		"Improve the wired run|Swap patch cables|Re-terminate the wall jacks")
	num("cable.udp_loss", "cable", "Wall port packet loss", "%", "lower", 3, limits(0.5, 2),
		"Datagrams lost between the two laptops.", "A healthy cable run loses essentially nothing.",
		"Fix loss on the cable run|Replace patch cables|Test a different wall port")
	num("cable.udp_jitter", "cable", "Wall port jitter", "ms", "lower", 1, limits(2, 10),
		"Variation in datagram timing between the two laptops.", "A healthy wired run delivers very evenly.",
		"Steady the wired link|Replace patch cables|Bypass old switches or powerline adapters")
	enum("cable.isolation", "cable", "Path between the laptops", 3, "none", "suspected filtered firewall", "The two laptops reach each other",
		"What stands between two laptops that are both on your network.", "Isolation stops printing, file sharing and casting.",
		"Remove the isolation|Turn off AP or port isolation in the router or switch|Put both ports in the same VLAN and off the Guest network|Allow NetPulse through the other laptop's firewall")
	enum("cable.peer", "cable", "Other laptop reachable", 2, "found", "", "Found on the same network",
		"Whether the second laptop running NetPulse can be seen.", "If both are online but cannot see each other, something is separating them.",
		"Let the two laptops see each other|Make sure the other laptop is in Listen mode|Turn off AP isolation / client isolation and use the main network, not Guest|Check that no VLAN or unbridged switch in the utility cupboard splits the ports|Allow NetPulse through the other laptop's firewall")
	num("lan.broadcast_rate", "cable", "Broadcast chatter", "packets/s", "lower", 2, limits(100, 500),
		"Discovery and broadcast messages heard on the home network.", "A storm, often a cabling loop, can stall the whole network.",
		"Calm a broadcast storm|Look for a cable plugged into the same switch twice|Unplug recently added devices one at a time")
	num("lan.dhcp_servers", "cable", "DHCP servers", "", "lower", 3, limits(1, 1),
		"Devices handing out network addresses.", "Two of them give out conflicting settings and devices drop offline at random.",
		"Keep only one DHCP server|Switch extra routers to access-point mode|Disable DHCP on every box except your main router")

	num("printer.unreachable", "printers", "Unreachable printers", "", "lower", 2, limits(0, 0),
		"Printers that announce themselves but refuse connections.", "They appear in the print dialog but nothing prints.",
		"Get the printer responding|Power the printer off and on|Join it to the main Wi-Fi, not Guest|Turn off client isolation on the router")
	enum("printer.subnet", "printers", "Printer on your network", 2, "same", "", "Same subnet as your devices",
		"Whether printers share your network segment.", "A printer on a Guest or separate subnet cannot be discovered.",
		"Move the printer to the main network|Reconnect the printer to the same Wi-Fi as your computers|Avoid the Guest network")
	enum("printer.discovery", "printers", "Printer discovery", 2, "announced", "filtered unreachable", "Announces itself on your network",
		"Whether the printer you pointed NetPulse at is also found automatically.", "Phones and laptops only list printers whose announcements reach them.",
		"Let devices find the printer|Put the printer and your devices on the same main network, not Guest|Turn off AP isolation and VLAN separation|If it must stay apart, add it by IP address on each computer")
	enum("printer.ip_drift", "printers", "Printer address stability", 1, "stable", "changed", "Same address as last scan",
		"Whether a printer's address changed since the last scan.", "Computers that stored the old address will fail to print.",
		"Pin the printer's address|Add a DHCP reservation for the printer in the router|Remove and re-add the printer on affected computers")

	num("call.mos", "call_dns", "Call quality score", "MOS", "higher", 2, limits(4.0, 3.5),
		"Estimated voice quality from 1 (unusable) to 5 (perfect).", "It predicts how video and Wi-Fi calls will sound.",
		"Improve call quality|Use a cable or move closer to the router|Enable QoS or SQM in the router|Pause uploads during calls")
	num("call.jitter", "call_dns", "Call jitter", "ms", "lower", 1, limits(15, 30),
		"Variation in packet timing during a simulated call.", "High jitter makes voices sound robotic.",
		"Reduce jitter|Use a cable|Avoid crowded Wi-Fi channels")
	num("call.loss", "call_dns", "Call packet loss", "%", "lower", 2, limits(1, 3),
		"Simulated voice packets that never came back.", "Lost packets are lost words.",
		"Stop lost audio|Check Wi-Fi signal and cabling|Read the hop table to locate the loss")
	enum("call.quic", "call_dns", "HTTP/3 (UDP 443)", 1, "open", "slow", "Open",
		"Whether modern web traffic over UDP 443 gets through.", "If blocked, sites fall back to slower connections.",
		"Allow UDP port 443|Check router firewall or security software|Ask your provider if they block or throttle UDP")
	num("dns.latency", "call_dns", "Your DNS response time", "ms", "lower", 1, limits(30, 100, "wireless", 60, 150),
		"Time your configured name server takes to find a website's address.", "Every new site waits for this first.",
		"Speed up name lookups|Set the router's DNS to 1.1.1.1 or 9.9.9.9")
	enum("dns.nxdomain", "call_dns", "DNS honesty", 2, "honest", "", "Says \"not found\" for names that do not exist",
		"Whether your name server invents answers for unknown names.", "Hijacked answers send you to advert or malicious pages.",
		"Use an honest DNS server|Set DNS to 1.1.1.1 or 9.9.9.9 in the router|Turn off your provider's search-assist option")

	num("transit.hops", "transit_interception", "Hops to the internet", "", "lower", 1, limits(15, 24, "wireless", 20, 30),
		"Routers your traffic passes on the way to a public server.", "Long detours add delay.",
		"Ask about routing|Send your provider the route table from the report")
	enum("transit.ipv6", "transit_interception", "IPv6", 1, "working", "none", "Working",
		"Whether the newer internet protocol works.", "Broken IPv6 makes some sites hang before falling back.",
		"Fix IPv6|Enable IPv6 in the router, or disable it fully if your provider does not offer it|Restart the router")
	num("transit.mtu", "transit_interception", "Path MTU", "bytes", "higher", 2, limits(1492, 1400),
		"Largest packet that crosses the whole path without being split.", "A black hole here makes some pages or VPNs hang.",
		"Fix the packet size|Set the router's WAN MTU to the measured value|Enable MSS clamping")
	num("transit.mtu6", "transit_interception", "IPv6 path MTU", "bytes", "higher", 2, limits(1492, 1280),
		"The largest IPv6 packet that reaches the internet unbroken.", "A wrong value makes some sites and video calls hang over IPv6.",
		"Fix the IPv6 packet size|Restart the router|Let the router advertise the right MTU for your connection (1492 for PPPoE)")
	enum("transit.tls", "transit_interception", "Secure connection check", 3, "clean", "unverified", "Certificates from public authorities",
		"Whether secure sites present certificates from expected public authorities.", "An unexpected authority means something may be reading your encrypted traffic.",
		"Find what is intercepting secure traffic|Check for antivirus HTTPS scanning, parental-control or work software|Remove root certificates you do not recognise|Do not enter passwords until resolved")
	enum("transit.dns_hijack", "transit_interception", "DNS tampering", 2, "clean", "differs", "Matches encrypted DNS",
		"Compares ordinary DNS answers with encrypted DNS answers.", "Mismatches can mean redirection by the router or provider.",
		"Stop DNS redirection|Check the router's DNS settings for unknown servers|Change the router password and update its firmware|Use encrypted DNS in your browser")
	enum("transit.proxy", "transit_interception", "Hidden web proxy", 2, "none", "", "No proxy",
		"Headers that reveal a proxy rewriting plain web traffic.", "A proxy can log or change pages.",
		"Remove the web proxy|Check device proxy settings|Ask your provider whether they run a transparent proxy")
	enum("transit.arp", "transit_interception", "Router impersonation (ARP)", 3, "clean", "", "One hardware address for the router",
		"Whether another device claims to be your router.", "Spoofing lets an attacker sit between you and the internet.",
		"Investigate a possible impostor|Disconnect unknown devices|Change the Wi-Fi password|Restart the router")

	num("security.unsafe", "security", "Unsafe services", "", "lower", 2, limits(0, 1),
		"Open ports using unencrypted or outdated protocols.", "Anyone on your network can read logins sent to them.",
		"Turn off unsafe services|Disable Telnet and FTP|Use HTTPS for router and device admin pages|Update device firmware")
	num("security.review", "security", "Services to review", "", "lower", 1, limits(0, 1000),
		"Services that work but are exposed or weakly protected: Remote Desktop, an unencrypted router sign-in page, old SSH algorithms or file sharing without encryption.", "They are not broken, but each one makes an attack on your network easier.",
		"Tighten these services|Turn off Remote Desktop where it is not used|Turn on HTTPS for the router's admin page and reach it that way|Update firmware, or disable old SSH algorithms and require SMB 3.1.1 encryption")
	num("security.upnp_forwards", "security", "Ports opened to the internet", "", "lower", 2, limits(0, 3),
		"Inbound doors opened on the router, usually automatically by UPnP.", "Each one exposes a device to the whole internet.",
		"Close unneeded port forwards|Review the list in the report|Disable UPnP in the router if you do not need it")

	num("host.suspicious", "host_security", "Suspicious programs", "", "lower", 3, limits(0, 0),
		"Programs on this computer that behave the way spyware or remote-access tools do.", "Such a program may be sending your data away or letting someone in.",
		"Check the suspicious programs|Open the program in the list and read why it was flagged|If you do not recognise it, disconnect from the internet and run a full antivirus scan|Change important passwords from another device")
	num("host.review", "host_security", "Programs to review", "", "lower", 1, limits(0, 1000),
		"Programs that are unusual but often harmless.", "A quick look confirms that you know each one.",
		"Look over the flagged programs|Open each one and check you installed it on purpose|Uninstall software you no longer use")
	num("host.exposed_ports", "host_security", "Ports open to your network", "", "lower", 1, limits(0, 1000),
		"Services on this computer that other devices on the network can reach.", "Every open port is a door; on public Wi-Fi strangers can knock on it.",
		"Close ports you do not need|Quit or uninstall the program that owns the port|Set it to listen on 127.0.0.1 only|Keep the system firewall switched on")
	add("host.download", "host_security", "App download at last check", "", "info", 0, nil,
		"Total data this computer's programs were receiving while measured.", "It shows what is using your line right now.",
		"Find a heavy app|Sort the list by download and close what you do not need")
	add("host.upload", "host_security", "App upload at last check", "", "info", 0, nil,
		"Total data this computer's programs were sending while measured.", "A large unexplained upload can mean a backup, or data being taken.",
		"Find a heavy app|Sort the list by upload and check each large sender")

	num("watchdog.outages", "watchdog", "Dropouts in 24 hours", "", "lower", 3, limits(0, 2),
		"Times the background monitor lost the router, provider or internet.", "It catches evening dropouts that a single test misses.",
		"Chase intermittent dropouts|Check which hop fails in the outage log|Send the log to your provider if the failures are beyond your router")
	num("watchdog.spikes", "watchdog", "Latency spikes in 24 hours", "", "lower", 1, limits(3, 20),
		"Periods when replies suddenly took far longer than normal.", "Spikes freeze calls and games even though nothing disconnects.",
		"Smooth out latency spikes|Note the times in the timeline and what was running then (backups, updates, uploads)|If the router spikes too, move closer or use a cable|If only the internet spikes, send the report to your provider")
	// Far above the grading thresholds: these mark stalls, not merely slow links.
	d.SpikeMS = map[string]float64{"router": 100, "modem": 100, "provider": 150, "internet": 250}

	return json.MarshalIndent(d, "", " ")
}

var features = map[string]bench.Feature{
	"speed": explain("Speed & Bufferbloat", "Download, upload, ping, and how much ping rises while the line is busy.",
		"It tells you whether you get what you pay for and whether calls survive a busy household.", "Test wired first, restart the modem and router, and enable SQM if the grade is C or worse."),
	"multihop": explain("Where is the fault?", "Probes your router, modem, provider and the public internet side by side.",
		"The first hop that loses data shows whether to blame your home or your provider.", "Loss at the router: fix Wi-Fi or cabling. Loss beyond it: send the report to your provider."),
	"wan": explain("Internet line", "Identifies your connection type, and reads the modem's signal page and the router's line status where they are shared.",
		"Normal values differ between fiber, cable, DSL and mobile.", "Keep connectors tight, avoid splitters, and give your provider the signal readings."),
	"wifi": explain("Wi-Fi & room test", "Signal, channel, width, encryption and WPS, plus a room-by-room walk-through.",
		"Most home complaints are weak or crowded Wi-Fi.", "Centre the router, pick a clear channel, use WPA2/WPA3 and add wired access points."),
	"cable": explain("In-wall cable test", "Two laptops running NetPulse measure the wiring between two ports.",
		"A single broken wire silently drops a gigabit port to 100 Mbps.", "Re-terminate bad wall jacks, replace patch cables and avoid old switches."),
	"devices": explain("Connected devices", "Lists devices on your network and the speeds they achieve.",
		"Unknown or greedy devices slow everyone down.", "Remove unknown devices, change the Wi-Fi password and schedule large backups overnight."),
	"printers": explain("Printers & smart devices", "Looks for printers and checks their print ports respond.",
		"Most printing problems are network problems.", "Keep printers on the main network with a reserved address."),
	"call_dns": explain("Calls & name lookups", "A simulated voice call, an HTTP/3 check and a DNS speed and honesty test.",
		"These decide how calls sound and how quickly pages start.", "Use SQM or QoS for calls and a fast, honest DNS server."),
	"transit_interception": explain("Route & privacy", "Maps the route to the internet and looks for tampering or interception.",
		"It reveals provider detours and anything reading your traffic.", "Remove unknown certificates and proxies; report bad routes to your provider."),
	"security": explain("Port security", "Checks which services are open on your devices and exposed to the internet.",
		"Old protocols and open ports are how home devices get taken over.", "Disable Telnet, FTP and UPnP, and keep firmware updated."),
	"host_security": explain("My Laptop Security & App Traffic", "Lists the programs on this computer that are using the network, the ports they open, who they talk to and how fast.",
		"Spyware and forgotten software show up here as open ports or unexpected connections.", "Open anything flagged, remove software you do not recognise, and keep the firewall on. A flag is a prompt to check, not proof of infection."),
	"watchdog": explain("24-hour watchdog", "Pings each checkpoint every 30 seconds and logs outages and latency spikes.",
		"Intermittent faults rarely happen while you are testing.", "Leave it running overnight, then export the report."),
}

func explain(title, what, why, improve string) bench.Feature {
	return bench.Feature{Title: title, What: what, Why: why, Improve: improve}
}

var hostRules = map[string]bench.HostRule{
	"temp_exec": rule("suspicious", "Runs from a temporary folder", "Installed software does not normally run from a temporary folder; malware often does.",
		"Note the program's location|Disconnect from the internet if you did not start it|Run a full antivirus scan"),
	"c2_port": rule("suspicious", "Connects on a known backdoor port", "This remote port is a common default for remote-control tools and botnets.",
		"Check what the program is|Look up the remote address|If unexpected, end the program and scan the computer"),
	"c2_lan": rule("review", "Uses a backdoor-style port on your network", "The port is a common default for remote-control tools, but the other end is on your own network.",
		"Confirm you know the other device|Turn off debugging features such as wireless ADB when done"),
	"c2_listen": rule("review", "Waits on a backdoor-style port", "This port is a common default for remote-control tools, and other devices can reach it.",
		"Check which program opened it|Close it if you did not set it up"),
	"app_mount": rule("review", "Runs from a mounted app image", "Portable app images run from a temporary mount. Usually harmless if you launched one.",
		"Confirm you started this app yourself|Download app images only from the maker's site"),
	"download_exec": rule("review", "Runs from your Downloads folder", "Software run straight from Downloads was never properly installed and is a common way in.",
		"Confirm you trust where it came from|Install the official version instead|Delete the download if unsure"),
	"raw_ip": rule("review", "Talks to a bare internet address", "The address has no name in DNS and does not belong to a large, well-known provider.",
		"Look up the address owner|Check the program is one you expect to go online"),
	"upload": rule("review", "Uploading heavily in the background", "A program kept sending more than 500 KB/s for about five seconds and is not a known browser, sync or call app installed in a standard folder.",
		"Check whether a backup or update is running|End the program if you do not recognise it"),
	"risky_port": rule("review", "Remote-access or file port open", "This service lets others log in or read files, and other devices can reach it.",
		"Turn the service off if you do not use it|Use a strong password and keep it updated|Never forward this port on the router"),
	"exposed_port": rule("review", "Port open to other devices", "The program accepts connections from the network, not just from this computer.",
		"Check you expect this program to accept connections|Set it to listen on 127.0.0.1 only, or close it"),
}

var hostParams = bench.HostParams{
	C2Ports:       []int{1337, 4444, 5555, 6667, 31337},
	UploadKBs:     500,
	UploadSamples: 3,
	Uploaders: values("firefox chrome chromium msedge brave opera vivaldi safari webkit com.apple.webkit librewolf zen " +
		"dropbox onedrive googledrive drivefs icloud cloudd bird nsurlsessiond syncthing rclone nextcloud megasync insync backblaze bzfilelist " +
		"zoom teams skype slack discord webex facetime avconferenced signal telegram whatsapp obs steam ssh scp rsync git"),
	ExpectedPorts: []int{67, 68, 123, 137, 138, 546, 547, 1900, 3702, 5353, 5355},
	RiskyPorts:    []int{21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5901, 6379, 9200, 11211, 27017},
	SystemPorts:   []int{135, 139, 445, 5040, 5357, 7680},
	SystemNames:   values("system svchost lsass services wininit spoolsv"),
	// Google, Cloudflare, Akamai, Amazon, Microsoft, Apple, Fastly, Meta, GitHub.
	TrustedASNs: []uint32{15169, 396982, 13335, 20940, 16625, 16509, 14618, 8075, 714, 6185, 54113, 32934, 36459},
	// Legal names as they appear in asn.bin, with the leading space or comma that
	// keeps look-alikes and rented servers (e.g. "Akamai Connected Cloud") out.
	TrustedOrgs: []string{" anthropic, ", " cloudflare, ", " cloudflare inc", " amazon.com", " amazon technologies",
		" amazon data services", " google llc", " microsoft corp", " apple inc", " akamai technologies",
		" akamai international", " fastly, inc", " github, inc", " facebook"},
}

func rule(level, label, what, fix string) bench.HostRule {
	return bench.HostRule{Level: level, Label: label, What: what, Fix: strings.Split(fix, "|")}
}
