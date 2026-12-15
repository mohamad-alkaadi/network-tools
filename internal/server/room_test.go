package server

import (
	"strconv"
	"strings"
	"testing"
)

// Short and numbered names are ordinary room names. A paired phone sends its own
// figures, so nothing is measured here.
func TestRoomNamesAccepted(t *testing.T) {
	s := newServer(t)
	for name, want := range map[string]int{
		"1": 200, "Room 1": 200, "Office": 200, "Kid's room": 200, strings.Repeat("é", 40): 200,
		"": 400, "   ": 400, strings.Repeat("a", 41): 400, "a\tb": 400,
	} {
		got := do(s, req{method: "POST", url: "/api/room-test", remote: "192.168.1.9:4000",
			header: map[string]string{"X-NetPulse": "1", "Cookie": cookieName + "=secret-token"}, body: `{"room":` + strconv.Quote(name) + `,"ping_ms":3}`}).Code
		if got != want {
			t.Errorf("%q = %d, want %d", name, got, want)
		}
	}
}
