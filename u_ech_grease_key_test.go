package tls

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"slices"
	"testing"
)

// BoringSSL fills the enc field of a GREASE encrypted_client_hello extension
// with the public half of a freshly generated X25519 key pair
// (setup_ech_grease). Nothing is ever computed with the private half, but the
// key has to stay a generated one, because random bytes look different: half of
// the time they have the top bit set, which no generated key has, and half of
// the time they are not a point on curve25519.

// isGeneratedX25519Key reports whether key could have come out of X25519 key
// generation: 32 bytes, in canonical form, and a point on curve25519 itself
// rather than on its twist. Three in four random 32-byte strings fail it.
func isGeneratedX25519Key(key []byte) bool {
	if len(key) != 32 {
		return false
	}
	be := bytes.Clone(key)
	slices.Reverse(be)
	u := new(big.Int).SetBytes(be)

	p := new(big.Int).Lsh(big.NewInt(1), 255)
	p.Sub(p, big.NewInt(19))
	if u.Cmp(p) >= 0 {
		return false
	}

	// v^2 = u^3 + 486662*u^2 + u has a solution v only for points on the curve.
	v2 := new(big.Int).Add(u, big.NewInt(486662))
	v2.Mul(v2, u)
	v2.Add(v2, big.NewInt(1))
	v2.Mul(v2, u)
	v2.Mod(v2, p)
	return big.Jacobi(v2, p) == 1
}

func marshalGREASEECH(t *testing.T, ext *GREASEEncryptedClientHelloExtension) []byte {
	t.Helper()
	b := make([]byte, ext.Len())
	if _, err := ext.Read(b); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("GREASEEncryptedClientHelloExtension.Read: %v", err)
	}
	return b
}

func TestGREASEECHKeyIsFreshX25519PublicKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func() *GREASEEncryptedClientHelloExtension
	}{
		{"zero value", func() *GREASEEncryptedClientHelloExtension { return &GREASEEncryptedClientHelloExtension{} }},
		{"BoringGREASEECH", BoringGREASEECH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A random string passes one time in four, so 64 draws tell a
			// generated key from a random one.
			const draws = 64
			seen := make(map[string]bool, draws)
			for range draws {
				ext := tc.new()
				wire := marshalGREASEECH(t, ext)
				_, _, _, key, _, err := parseECHExt(wire[4:]) // after the type and length
				if err != nil {
					t.Fatalf("parseECHExt(%x): %v", wire[4:], err)
				}
				if !isGeneratedX25519Key(key) {
					t.Errorf("encapsulated key %x is not a generated X25519 public key", key)
				}
				if seen[string(key)] {
					t.Errorf("encapsulated key %x was sent by two extensions", key)
				}
				seen[string(key)] = true

				if again := marshalGREASEECH(t, ext); !bytes.Equal(again, wire) {
					t.Errorf("second marshal of one extension = %x, want %x", again, wire)
				}
			}
		})
	}
}

// A client that is sent a HelloRetryRequest repeats the GREASE extension of its
// first ClientHello unchanged.
func TestGREASEECHIsRepeatedAfterHelloRetryRequest(t *testing.T) {
	c, s := localPipe(t)
	defer c.Close()
	defer s.Close()

	// The client sends no key share for P-384, so a server that accepts nothing
	// else has to ask for one.
	serverConfig := testConfig.Clone()
	serverConfig.CurvePreferences = []CurveID{CurveP384}
	serverErr := make(chan error, 1)
	go func() { serverErr <- Server(s, serverConfig).Handshake() }()

	rec := &recordingConn{Conn: c}
	client := UClient(rec, &Config{ServerName: "example.golang", InsecureSkipVerify: true}, HelloChrome_120)
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	var sent []byte
	for i := 0; i < len(rec.flows); i += 2 { // the client sends the even flows
		sent = append(sent, rec.flows[i]...)
	}
	var exts [][]byte
	for len(sent) >= recordHeaderLen {
		n := int(sent[3])<<8 | int(sent[4])
		typ, body := recordType(sent[0]), sent[recordHeaderLen:recordHeaderLen+n]
		sent = sent[recordHeaderLen+n:]
		if typ != recordTypeHandshake || body[0] != typeClientHello {
			continue
		}
		var hello clientHelloMsg
		if !hello.unmarshal(body) {
			t.Fatalf("ClientHello %d does not parse: %x", len(exts)+1, body)
		}
		exts = append(exts, hello.encryptedClientHello)
	}

	if len(exts) != 2 {
		t.Fatalf("client sent %d ClientHellos, want 2", len(exts))
	}
	if len(exts[0]) == 0 {
		t.Fatal("first ClientHello has no encrypted_client_hello extension")
	}
	if !bytes.Equal(exts[0], exts[1]) {
		t.Errorf("encrypted_client_hello in the second ClientHello = %x, want the first one's %x", exts[1], exts[0])
	}
}

// BenchmarkGREASEECH builds the extension as a Chrome ClientHello does, once
// per connection.
func BenchmarkGREASEECH(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		ext := BoringGREASEECH()
		buf := make([]byte, ext.Len())
		if _, err := ext.Read(buf); err != nil && !errors.Is(err, io.EOF) {
			b.Fatal(err)
		}
	}
}
