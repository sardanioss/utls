package tls

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"slices"
	"strconv"
	"testing"
)

// Firefox fills the encapsulated key of a GREASE encrypted_client_hello
// extension with 32 random bytes (tls13_MaybeGreaseEch in NSS), where Chrome
// sends a generated X25519 public key (setup_ech_grease in BoringSSL). The top
// bit of the last byte gives one away from the other: it is always clear in a
// generated key and set half of the time in random bytes.

// greaseKeyDraws is how many keys a test looks at. Random keys all agree in one
// bit with a probability of 2^-255 over this many, so a test that wants to see
// the bit both ways does not fail by chance.
const greaseKeyDraws = 256

// sentGREASEKey returns the encapsulated key that ext puts on the wire.
func sentGREASEKey(t *testing.T, ext *GREASEEncryptedClientHelloExtension) []byte {
	t.Helper()
	b := make([]byte, ext.Len())
	if _, err := ext.Read(b); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("GREASEEncryptedClientHelloExtension.Read: %v", err)
	}
	_, _, _, key, _, err := parseECHExt(b[4:]) // after the type and length
	if err != nil {
		t.Fatalf("parseECHExt(%x): %v", b[4:], err)
	}
	return key
}

// checkGREASEKeys draws keys and checks that they are all different, 32 bytes
// long, and random bytes or generated keys as wanted.
func checkGREASEKeys(t *testing.T, wantRandom bool, draw func() []byte) {
	t.Helper()
	topBitSet := 0
	seen := make(map[string]bool, greaseKeyDraws)
	for range greaseKeyDraws {
		key := draw()
		if len(key) != 32 {
			t.Fatalf("encapsulated key is %d bytes, want 32", len(key))
		}
		if seen[string(key)] {
			t.Fatalf("encapsulated key %x was sent twice", key)
		}
		seen[string(key)] = true
		if key[31]&0x80 != 0 {
			topBitSet++
		}
	}
	switch {
	case !wantRandom && topBitSet != 0:
		t.Errorf("%d of %d keys have the top bit set, want 0: they are not X25519 public keys", topBitSet, greaseKeyDraws)
	case wantRandom && (topBitSet == 0 || topBitSet == greaseKeyDraws):
		t.Errorf("%d of %d keys have the top bit set, want some and not all: they are not random bytes", topBitSet, greaseKeyDraws)
	}
}

func TestGREASEKeyOfExtension(t *testing.T) {
	for _, tc := range []struct {
		name       string
		new        func() *GREASEEncryptedClientHelloExtension
		wantRandom bool
	}{
		{
			name: "zero value",
			new: func() *GREASEEncryptedClientHelloExtension {
				return &GREASEEncryptedClientHelloExtension{}
			},
		},
		{
			name: "BoringGREASEECH",
			new:  BoringGREASEECH,
		},
		{
			name: "RandomEncapsulatedKey",
			new: func() *GREASEEncryptedClientHelloExtension {
				return &GREASEEncryptedClientHelloExtension{RandomEncapsulatedKey: true}
			},
			wantRandom: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkGREASEKeys(t, tc.wantRandom, func() []byte {
				ext := tc.new()
				key := sentGREASEKey(t, ext)
				// The ClientHello that answers a HelloRetryRequest reads the
				// same extension again and has to repeat the key.
				if again := sentGREASEKey(t, ext); !bytes.Equal(again, key) {
					t.Errorf("second read of one extension sent key %x, want %x", again, key)
				}
				return key
			})
		})
	}
}

// A key set by the caller is sent as it is, with the option or without.
func TestGREASEKeySetByCallerIsKept(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	for _, random := range []bool{false, true} {
		ext := &GREASEEncryptedClientHelloExtension{EncapsulatedKey: want, RandomEncapsulatedKey: random}
		if got := sentGREASEKey(t, ext); !bytes.Equal(got, want) {
			t.Errorf("RandomEncapsulatedKey = %t: sent key %x, want the caller's %x", random, got, want)
		}
	}
}

// The keys as they are in a complete ClientHello.
func TestGREASEKeyOfHello(t *testing.T) {
	for _, tc := range []struct {
		id         ClientHelloID
		wantRandom bool
	}{
		{id: HelloFirefox_120, wantRandom: true},
		{id: HelloChrome_Auto},
	} {
		t.Run(tc.id.Str(), func(t *testing.T) {
			checkGREASEKeys(t, tc.wantRandom, func() []byte {
				client := UClient(nil, &Config{ServerName: "example.com"}, tc.id)
				if err := client.BuildHandshakeState(); err != nil {
					t.Fatalf("BuildHandshakeState: %v", err)
				}
				var hello clientHelloMsg
				if !hello.unmarshal(client.HandshakeState.Hello.Raw) {
					t.Fatalf("ClientHello does not parse: %x", client.HandshakeState.Hello.Raw)
				}
				_, _, _, key, _, err := parseECHExt(hello.encryptedClientHello)
				if err != nil {
					t.Fatalf("parseECHExt(%x): %v", hello.encryptedClientHello, err)
				}
				return key
			})
		})
	}
}

// declaredHelloIDs returns every ClientHelloID in u_common.go whose client is
// the constant named clientConst, which has the value client. It reads the
// source so that a hello added later is found without being listed here.
func declaredHelloIDs(t *testing.T, clientConst, client string) []ClientHelloID {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "u_common.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	var ids []ClientHelloID
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if typ, ok := lit.Type.(*ast.Ident); !ok || typ.Name != "ClientHelloID" {
			return true
		}
		var clientExpr, versionExpr ast.Expr
		for i, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				switch kv.Key.(*ast.Ident).Name {
				case "Client":
					clientExpr = kv.Value
				case "Version":
					versionExpr = kv.Value
				}
				continue
			}
			switch i {
			case 0:
				clientExpr = elt
			case 1:
				versionExpr = elt
			}
		}
		if name, ok := clientExpr.(*ast.Ident); !ok || name.Name != clientConst {
			return true
		}
		version, ok := versionExpr.(*ast.BasicLit)
		if !ok {
			t.Fatalf("a ClientHelloID of %s has a version that is not a string literal", clientConst)
		}
		v, err := strconv.Unquote(version.Value)
		if err != nil {
			t.Fatalf("version %s of a ClientHelloID of %s: %v", version.Value, clientConst, err)
		}
		ids = append(ids, ClientHelloID{Client: client, Version: v})
		return true
	})
	return ids
}

// Every Firefox hello with a GREASE ECH extension has to send random bytes, and
// no Chrome hello may.
func TestGREASEKeyOptionOfEveryHello(t *testing.T) {
	for _, tc := range []struct {
		clientConst string
		client      string
		known       ClientHelloID // has the extension; shows that the search works
		wantRandom  bool
	}{
		{clientConst: "helloFirefox", client: helloFirefox, known: HelloFirefox_120, wantRandom: true},
		{clientConst: "helloChrome", client: helloChrome, known: HelloChrome_133},
	} {
		t.Run(tc.client, func(t *testing.T) {
			var withECH []ClientHelloID
			for _, id := range declaredHelloIDs(t, tc.clientConst, tc.client) {
				spec, err := UTLSIdToSpec(id)
				if err != nil {
					t.Errorf("UTLSIdToSpec(%s): %v", id.Str(), err)
					continue
				}
				for _, ext := range spec.Extensions {
					ech, ok := ext.(*GREASEEncryptedClientHelloExtension)
					if !ok {
						continue
					}
					withECH = append(withECH, id)
					if ech.RandomEncapsulatedKey != tc.wantRandom {
						t.Errorf("%s: RandomEncapsulatedKey = %t, want %t", id.Str(), ech.RandomEncapsulatedKey, tc.wantRandom)
					}
				}
			}
			if !slices.Contains(withECH, tc.known) {
				t.Errorf("hellos with a GREASE ECH extension = %v, want %s among them", withECH, tc.known.Str())
			}
		})
	}
}
