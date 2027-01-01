package support

import (
	"crypto/x509"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A zero byte in a key identifier made Postgres refuse the whole certificate.
func TestCertificateKeyIDsAreText(t *testing.T) {
	c := X509ToOAMTLSCertificate(&x509.Certificate{
		SerialNumber:   big.NewInt(42),
		NotBefore:      time.Unix(0, 0),
		NotAfter:       time.Unix(1, 0),
		SubjectKeyId:   []byte{0xd7, 0x00, 0x10, 0x4e},
		AuthorityKeyId: []byte{0xff, 0x5f, 0x00},
	})
	if c.SubjectKeyID != "d700104e" || c.AuthorityKeyID != "ff5f00" {
		t.Errorf("key IDs = %q, %q; want hexadecimal text", c.SubjectKeyID, c.AuthorityKeyID)
	}

	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, `\u0000`) || strings.Contains(s, `\ufffd`) {
		t.Errorf("the stored JSON holds raw bytes: %s", s)
	}

	// a certificate without key identifiers keeps empty fields
	c = X509ToOAMTLSCertificate(&x509.Certificate{SerialNumber: big.NewInt(1)})
	if c.SubjectKeyID != "" || c.AuthorityKeyID != "" {
		t.Errorf("key IDs = %q, %q; want none", c.SubjectKeyID, c.AuthorityKeyID)
	}
}
