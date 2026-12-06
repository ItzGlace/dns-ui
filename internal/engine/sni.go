package engine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
)

var errNoSNI = errors.New("no server name in the TLS hello")

// readClientHello reads the TLS records that carry the ClientHello and returns every byte read
// (to replay to the destination) and the server name.
func readClientHello(r io.Reader) ([]byte, string, error) {
	var raw []byte
	var hs []byte
	need := -1
	for need < 0 || len(hs) < need {
		var h [5]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return raw, "", err
		}
		raw = append(raw, h[:]...)
		if h[0] != 0x16 {
			return raw, "", errors.New("not a TLS handshake")
		}
		n := int(binary.BigEndian.Uint16(h[3:5]))
		if n == 0 || n > 1<<14+2048 {
			return raw, "", errors.New("bad TLS record")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return raw, "", err
		}
		raw = append(raw, body...)
		hs = append(hs, body...)
		if need < 0 && len(hs) >= 4 {
			if hs[0] != 0x01 {
				return raw, "", errors.New("not a ClientHello")
			}
			length := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			need = 4 + length // handshake header plus body
			if need > 1<<16 {
				return raw, "", errors.New("ClientHello too large")
			}
		}
		if len(raw) > 1<<17 {
			return raw, "", errors.New("ClientHello too large")
		}
	}
	name, err := parseSNI(hs[4:need])
	return raw, name, err
}

// parseSNI reads the server_name extension from a ClientHello body.
func parseSNI(b []byte) (string, error) {
	// version(2) random(32)
	if len(b) < 34 {
		return "", errNoSNI
	}
	b = b[34:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return "", errNoSNI
	}
	if len(b) < 2 {
		return "", errNoSNI
	}
	ext := b[2:]
	if n := int(binary.BigEndian.Uint16(b)); n < len(ext) {
		ext = ext[:n]
	}
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		n := int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			break
		}
		data := ext[4 : 4+n]
		ext = ext[4+n:]
		if typ != 0 || len(data) < 2 {
			continue
		}
		list := data[2:]
		for len(list) >= 3 {
			nt := list[0]
			nl := int(binary.BigEndian.Uint16(list[1:]))
			if len(list) < 3+nl {
				break
			}
			if nt == 0 {
				return strings.ToLower(string(list[3 : 3+nl])), nil
			}
			list = list[3+nl:]
		}
	}
	return "", errNoSNI
}

// readHTTPHost reads an HTTP request head and returns every byte read, the Host and the path.
func readHTTPHost(r io.Reader) ([]byte, string, string, error) {
	var buf bytes.Buffer
	// a request head is never this big; without a limit one slow client could fill memory
	br := bufio.NewReaderSize(io.TeeReader(io.LimitReader(r, 16<<10), &buf), 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		return buf.Bytes(), "", "", err
	}
	host := req.Host
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	// the bufio reader may have read past the head: keep exactly what came in
	return buf.Bytes(), strings.ToLower(host), req.URL.Path, nil
}
