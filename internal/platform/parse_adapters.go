package platform

import "encoding/json"

// adapter is one row of the PowerShell adapter query on Windows.
type adapter struct {
	Name                     string
	Speed                    uint64
	ReceivedPacketErrors     uint64
	OutboundPacketErrors     uint64
	ReceivedDiscardedPackets uint64
	OutboundDiscardedPackets uint64
	ReceivedBytes            uint64
	SentBytes                uint64
}

type adapterInfo struct {
	SpeedMbps int
	Counters
}

func parseAdapters(out []byte, name string) *adapterInfo {
	var list []adapter
	if json.Unmarshal(out, &list) != nil {
		var one adapter // PowerShell emits a bare object for a single adapter
		if json.Unmarshal(out, &one) != nil {
			return nil
		}
		list = []adapter{one}
	}
	for _, a := range list {
		if a.Name == name {
			return &adapterInfo{int(a.Speed / 1e6), Counters{RxErrors: a.ReceivedPacketErrors, TxErrors: a.OutboundPacketErrors,
				RxDropped: a.ReceivedDiscardedPackets, TxDropped: a.OutboundDiscardedPackets, RxBytes: a.ReceivedBytes, TxBytes: a.SentBytes}}
		}
	}
	return nil
}
