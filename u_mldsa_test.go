package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// newMLDSATestServer starts a crypto/tls server with an ML-DSA certificate of
// the given parameters and an ECDSA one, and returns its address and a pool
// that trusts both.
func newMLDSATestServer(t *testing.T, params mldsa.Parameters) (string, *x509.CertPool) {
	t.Helper()
	pool := x509.NewCertPool()
	newCertificate := func(key crypto.Signer) stdtls.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "example.com"},
			DNSNames:     []string{"example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool.AddCert(certificate)
		return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate}
	}
	mldsaKey, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &stdtls.Config{Certificates: []stdtls.Certificate{newCertificate(mldsaKey), newCertificate(ecdsaKey)}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				server := stdtls.Server(conn, config)
				if server.Handshake() == nil {
					_, _ = server.Read(make([]byte, 1))
				}
			}()
		}
	}()
	return listener.Addr().String(), pool
}

// mldsaSpec is HelloChrome_133 with the ML-DSA schemes first in
// signature_algorithms, as Chrome sends them since 2026.
func mldsaSpec(t *testing.T) *ClientHelloSpec {
	t.Helper()
	spec, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	for _, extension := range spec.Extensions {
		if signatures, ok := extension.(*SignatureAlgorithmsExtension); ok {
			signatures.SupportedSignatureAlgorithms = append([]SignatureScheme{MLDSA44, MLDSA65, MLDSA87}, signatures.SupportedSignatureAlgorithms...)
		}
	}
	return &spec
}

func dialMLDSATestServer(t *testing.T, addr string, pool *x509.CertPool, spec *ClientHelloSpec) (ConnectionState, error) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	uConn := UClient(conn, &Config{ServerName: "example.com", RootCAs: pool}, HelloCustom)
	if err := uConn.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	err = uConn.Handshake()
	return uConn.ConnectionState(), err
}

// A server with an ML-DSA and an ECDSA certificate picks ML-DSA for a client
// that offers it. The client must verify the certificate and CertificateVerify.
func TestMLDSAServerCertificate(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			addr, pool := newMLDSATestServer(t, params)
			state, err := dialMLDSATestServer(t, addr, pool, mldsaSpec(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := state.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
				t.Fatalf("server certificate has a %T key, want ML-DSA", state.PeerCertificates[0].PublicKey)
			}
			if len(state.VerifiedChains) != 1 {
				t.Fatalf("%d verified chains, want 1", len(state.VerifiedChains))
			}
		})
	}
}

// A client that does not offer ML-DSA gets the ECDSA certificate, so the
// defaults of the library are unchanged.
func TestMLDSAServerCertificateNotOffered(t *testing.T) {
	addr, pool := newMLDSATestServer(t, mldsa.MLDSA44())
	spec, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	state, err := dialMLDSATestServer(t, addr, pool, &spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("server certificate has a %T key, want ECDSA", state.PeerCertificates[0].PublicKey)
	}
}

// ML-DSA is defined for TLS 1.3 only: a TLS 1.2 connection gets the ECDSA
// certificate even when the client offers ML-DSA.
func TestMLDSAServerCertificateTLS12(t *testing.T) {
	addr, pool := newMLDSATestServer(t, mldsa.MLDSA44())
	spec := mldsaSpec(t)
	for _, extension := range spec.Extensions {
		if versions, ok := extension.(*SupportedVersionsExtension); ok {
			versions.Versions = []uint16{GREASE_PLACEHOLDER, VersionTLS12}
		}
	}
	state, err := dialMLDSATestServer(t, addr, pool, spec)
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != VersionTLS12 {
		t.Fatalf("version %x, want TLS 1.2", state.Version)
	}
	if _, ok := state.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("server certificate has a %T key, want ECDSA", state.PeerCertificates[0].PublicKey)
	}
}

func TestMLDSASignatureSchemes(t *testing.T) {
	for _, s := range []SignatureScheme{MLDSA44, MLDSA65, MLDSA87} {
		sigType, hash, err := typeAndHashFromSignatureScheme(s)
		if err != nil || sigType != signatureMLDSA || hash != directSigning {
			t.Errorf("%v: type %d hash %v err %v", s, sigType, hash, err)
		}
		if !isMLDSASignatureAlgorithmOffered(s, []SignatureScheme{ECDSAWithP256AndSHA256, s}) {
			t.Errorf("%v is not accepted when offered", s)
		}
		if isMLDSASignatureAlgorithmOffered(s, []SignatureScheme{ECDSAWithP256AndSHA256}) {
			t.Errorf("%v is accepted when not offered", s)
		}
	}
}
