package probes

import (
	"context"
	"net"
	"testing"
)

// Any QUIC answer proves UDP 443 is open: a Version Negotiation packet, or the
// version 1 packets some resolvers send instead.
func TestQUICReplyAcceptsAnyQUICAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		reply []byte
		ok    bool
	}{
		"version negotiation": {[]byte{0xcc, 0, 0, 0, 0, 0, 8, 1}, true},
		"version 1":           {[]byte{0xe6, 0, 0, 0, 1, 16, 1, 2}, true},
		"short header":        {[]byte{0x40, 0, 0, 0, 0, 0, 0, 0}, false},
		"not quic":            {[]byte("HTTP/1.1 400"), false},
		"truncated":           {[]byte{0xcc, 0, 0}, false},
	} {
		server, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 1500)
			if _, from, err := server.ReadFrom(buf); err == nil {
				server.WriteTo(c.reply, from)
			}
		}()
		if _, ok := quicReply(context.Background(), server.LocalAddr().String()); ok != c.ok {
			t.Errorf("%s: ok=%v", name, ok)
		}
		server.Close()
	}
}
