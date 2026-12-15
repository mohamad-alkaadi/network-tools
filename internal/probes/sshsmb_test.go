package probes

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func kexPacket(kex, c2s, s2c string) []byte {
	p := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{kex, "ssh-ed25519", c2s, s2c, "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(list)))
		p = append(p, list...)
	}
	p = append(p, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	const pad = 4
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))
	return append(append(append(out, pad), p...), make([]byte, pad)...)
}

func TestReadSSHWeakAlgorithms(t *testing.T) {
	for name, c := range map[string]struct {
		stream []byte
		banner string
		weak   []string
	}{
		"modern": {append([]byte("SSH-2.0-OpenSSH_9.6\r\n"), kexPacket("curve25519-sha256", "aes128-ctr", "aes128-ctr")...), "SSH-2.0-OpenSSH_9.6", nil},
		"old": {append([]byte("hello\r\nSSH-2.0-dropbear\r\n"), kexPacket("diffie-hellman-group14-sha1,diffie-hellman-group1-sha1", "aes128-ctr,3des-cbc", "arcfour128,3des-cbc")...),
			"SSH-2.0-dropbear", []string{"diffie-hellman-group1-sha1", "3des-cbc", "arcfour128"}},
		"banner only": {[]byte("SSH-2.0-x\r\n"), "SSH-2.0-x", nil},
		"truncated":   {append([]byte("SSH-2.0-x\r\n"), kexPacket("diffie-hellman-group1-sha1", "", "")[:30]...), "SSH-2.0-x", nil},
		"huge length": {[]byte("SSH-2.0-x\r\n\xff\xff\xff\xff\x00"), "SSH-2.0-x", nil},
		"not ssh":     {[]byte("220 ftp ready\r\n"), "220 ftp ready", nil},
	} {
		var sent bytes.Buffer
		banner, weak := readSSH(bufio.NewReader(bytes.NewReader(c.stream)), &sent)
		if banner != c.banner || !slices.Equal(weak, c.weak) {
			t.Errorf("%s: %q %q, want %q %q", name, banner, weak, c.banner, c.weak)
		}
	}
}

func smbReply(dialect uint16, caps uint32, cipher int) []byte {
	m := make([]byte, 128)
	copy(m, "\xfeSMB")
	le := binary.LittleEndian
	le.PutUint16(m[64:], 65)
	le.PutUint16(m[68:], dialect)
	le.PutUint32(m[88:], caps)
	if cipher >= 0 {
		le.PutUint16(m[70:], 2)
		le.PutUint32(m[124:], 128)
		m = append(m, 1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0) // preauth, padded to 8
		m = append(m, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0, byte(cipher), 0)
	}
	return m
}

func TestParseSMBNegotiate(t *testing.T) {
	denied := smbReply(0x0311, 0, 2)
	denied[8] = 1 // NTSTATUS failure
	for name, c := range map[string]struct {
		msg     []byte
		dialect string
		enc     bool
	}{
		"3.1.1 aes-gcm":  {smbReply(0x0311, 0, 2), "SMB 3.1.1", true},
		"3.1.1 no share": {smbReply(0x0311, 0, 0), "SMB 3.1.1", false},
		"3.0 capability": {smbReply(0x0300, 0x40, -1), "SMB 3.0", true},
		"3.0.2 plain":    {smbReply(0x0302, 0, -1), "SMB 3.0.2", false},
		"2.1":            {smbReply(0x0210, 0, -1), "SMB 2.1", false},
		"refused":        {denied, "", false},
		"cut short":      {smbReply(0x0311, 0, 2)[:100], "SMB 3.1.1", false},
		"garbage":        {[]byte("nope"), "", false},
	} {
		d, enc := parseSMBNegotiate(c.msg)
		if d != c.dialect || enc != c.enc {
			t.Errorf("%s: %q %v, want %q %v", name, d, enc, c.dialect, c.enc)
		}
	}
}

func TestSMBRequestOffersEncryption(t *testing.T) {
	r := smbNegotiateRequest()
	le := binary.LittleEndian
	if int(binary.BigEndian.Uint32(r)) != len(r)-4 {
		t.Fatal("bad frame length")
	}
	m := r[4:]
	off, n := int(le.Uint32(m[64+28:])), int(le.Uint16(m[64+32:]))
	if off%8 != 0 || n != 2 || le.Uint16(m[off:]) != 1 || le.Uint16(m[64+36+8:]) != 0x0311 {
		t.Fatalf("contexts at %d, count %d", off, n)
	}
}

func TestGradeService(t *testing.T) {
	lan, self := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		ip     netip.Addr
		port   int
		banner string
		extra  string
		router bool
		grade  string
		detail string
	}{
		{lan, 3389, "", "", false, gradeExposed, "Remote Desktop"},
		{self, 3389, "", "", false, gradeSafe, "this computer"},
		{lan, 22, "SSH-2.0-OpenSSH_9.6", "", false, gradeSafe, "OpenSSH"},
		{lan, 22, "SSH-2.0-dropbear", "3des-cbc", false, gradeCrypto, "3des-cbc"},
		{lan, 22, "SSH-1.99-x", "", false, gradeUnsafe, "Old SSH"},
		{lan, 445, "SMB 3.1.1", "encrypted", false, gradeSafe, "3.1.1"},
		{lan, 445, "SMB 3.1.1", "", false, gradeNoSMBEnc, "no encryption"},
		{lan, 445, "SMB 3.0", "encrypted", false, gradeNoSMBEnc, "3.0"},
		{lan, 445, "SMB 2.1", "", false, gradeUnsafe, "2.1"},
		{lan, 445, "", "", false, gradeUnsafe, "SMB 1"},
		{lan, 80, "page", "", true, gradeAdmin, "without encryption"},
		{lan, 8080, "unreadable", "", true, gradeAdmin, "without encryption"},
		{lan, 80, "login", "", true, gradeUnsafe, "Password"},
		{lan, 80, "redirect-https", "", true, gradeSafe, "HTTPS"},
		{lan, 80, "page", "", false, gradeSafe, "without a login"},
		{lan, 23, "", "", false, gradeUnsafe, "Unencrypted"},
		{lan, 443, "", "TLS 1.0", false, gradeUnsafe, "TLS 1.0"},
		{lan, 443, "", "TLS 1.3", false, gradeSafe, "TLS 1.3"},
	} {
		detail, grade := gradeService(c.ip, c.port, c.banner, c.extra, c.router)
		if grade != c.grade || !strings.Contains(detail, c.detail) {
			t.Errorf("%s:%d %q %q router=%v: %q %q", c.ip, c.port, c.banner, c.extra, c.router, grade, detail)
		}
	}
}

func TestSortBySafety(t *testing.T) {
	rows := [][]string{{"", "", "", "", gradeSafe}, {"", "", "", "", gradeAdmin}, {"", "", "", "", gradeUnsafe}}
	sortBySafety(rows)
	if rows[0][4] != gradeUnsafe || rows[1][4] != gradeAdmin || rows[2][4] != gradeSafe {
		t.Fatal(rows)
	}
}
