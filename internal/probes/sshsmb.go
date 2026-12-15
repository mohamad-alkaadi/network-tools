package probes

// Just enough of SSH and SMB2 to read which protections a server offers. No
// sign-in is attempted: both exchanges happen before authentication.

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
)

const maxSSHPacket = 35000 // RFC 4253 minimum every peer must accept

// weakSSH are the deprecated key exchange and cipher names.
var weakSSH = []string{"diffie-hellman-group1-sha1", "3des-cbc", "arcfour", "arcfour128", "arcfour256"}

// readSSH reads the server's identification line, answers with ours and returns
// the deprecated algorithms named in its key exchange announcement.
func readSSH(r *bufio.Reader, w io.Writer) (banner string, weak []string) {
	// A server may send other lines before its identification.
	for i := 0; i < 8; i++ {
		l, err := r.ReadSlice('\n')
		line := strings.TrimSpace(string(l[:min(len(l), 255)]))
		if i == 0 || strings.HasPrefix(line, "SSH-") {
			banner = line
		}
		if err != nil || strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	if !strings.HasPrefix(banner, "SSH-2.0") {
		return banner, nil
	}
	if _, err := io.WriteString(w, "SSH-2.0-NetPulse\r\n"); err != nil {
		return banner, nil
	}
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return banner, nil
	}
	n := int(binary.BigEndian.Uint32(head[:])) - 1 - int(head[4])
	if n < 17 || n > maxSSHPacket {
		return banner, nil
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil || p[0] != 20 { // SSH_MSG_KEXINIT
		return banner, nil
	}
	p = p[17:]
	// Lists in order: key exchange, host key, cipher both ways.
	for i := 0; i < 4 && len(p) >= 4; i++ {
		size := int(binary.BigEndian.Uint32(p))
		if size < 0 || size > len(p)-4 {
			break
		}
		if i != 1 {
			for _, name := range strings.Split(string(p[4:4+size]), ",") {
				if slices.Contains(weakSSH, name) && !slices.Contains(weak, name) {
					weak = append(weak, name)
				}
			}
		}
		p = p[4+size:]
	}
	return banner, weak
}

const (
	smbHeader    = 64
	smbDialect30 = 0x0300
	smbDialect31 = 0x0311
	smbCapCrypt  = 0x40
)

// smbNegotiateRequest is an SMB2 NEGOTIATE offering every dialect from 2.0.2
// to 3.1.1, with encryption.
func smbNegotiateRequest() []byte {
	le := binary.LittleEndian
	dialects := []uint16{0x0202, 0x0210, smbDialect30, 0x0302, smbDialect31}
	m := make([]byte, smbHeader+36)
	copy(m, "\xfeSMB")
	m[4] = smbHeader // command 0 = NEGOTIATE
	body := m[smbHeader:]
	body[0], body[2], body[4] = 36, byte(len(dialects)), 1
	body[8] = smbCapCrypt
	rand.Read(body[12:28]) // client GUID
	for _, d := range dialects {
		m = le.AppendUint16(m, d)
	}
	pad := func() {
		for len(m)%8 != 0 {
			m = append(m, 0)
		}
	}
	context := func(kind uint16, data []byte) {
		pad()
		m = le.AppendUint16(m, kind)
		m = le.AppendUint16(m, uint16(len(data)))
		m = append(append(m, 0, 0, 0, 0), data...)
	}
	pad()
	le.PutUint32(m[smbHeader+28:], uint32(len(m))) // context offset
	le.PutUint16(m[smbHeader+32:], 2)              // context count
	preauth := []byte{1, 0, 32, 0, 1, 0}           // one hash (SHA-512), 32 byte salt
	salt := make([]byte, 32)
	rand.Read(salt)
	context(1, append(preauth, salt...))
	context(2, []byte{4, 0, 2, 0, 1, 0, 4, 0, 3, 0}) // AES GCM and CCM, 128 and 256
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...)
}

// parseSMBNegotiate reads a NEGOTIATE response starting at its SMB2 header.
func parseSMBNegotiate(m []byte) (dialect string, encrypted bool) {
	le := binary.LittleEndian
	if len(m) < smbHeader+28 || string(m[:4]) != "\xfeSMB" || le.Uint32(m[8:]) != 0 {
		return "", false
	}
	body := m[smbHeader:]
	d := le.Uint16(body[4:])
	dialect = fmt.Sprintf("SMB %d.%d", d>>8, d>>4&0x0f)
	if d&0x0f != 0 {
		dialect += fmt.Sprintf(".%d", d&0x0f)
	}
	switch {
	case d < smbDialect30:
	case d < smbDialect31:
		encrypted = le.Uint32(body[24:])&smbCapCrypt != 0
	case len(body) >= 64:
		off := int(le.Uint32(body[60:]))
		for i := 0; i < int(le.Uint16(body[6:])) && off >= smbHeader && off+8 <= len(m); i++ {
			kind, size := le.Uint16(m[off:]), int(le.Uint16(m[off+2:]))
			if off+8+size > len(m) {
				break
			}
			if kind == 2 && size >= 4 { // encryption: count, then the chosen cipher
				encrypted = le.Uint16(m[off+10:]) != 0
			}
			off += (8 + size + 7) &^ 7
		}
	}
	return dialect, encrypted
}

// smbNegotiate asks the server which dialect it picks.
func smbNegotiate(c net.Conn) (string, bool) {
	if _, err := c.Write(smbNegotiateRequest()); err != nil {
		return "", false
	}
	var size [4]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return "", false
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < smbHeader || n > 64<<10 {
		return "", false
	}
	m := make([]byte, n)
	if _, err := io.ReadFull(c, m); err != nil {
		return "", false
	}
	return parseSMBNegotiate(m)
}
