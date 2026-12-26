// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package pqctest provides ML-DSA test fixtures.
package pqctest

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	tsx509 "github.com/sigstore/timestamp-authority/v2/pkg/x509"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
	"github.com/stretchr/testify/require"
)

// CA is a certificate authority that issues Fulcio-style certificates.
type CA struct {
	root.FulcioCertificateAuthority
	IntermediateKey crypto.Signer
}

// NewCA creates a CA with an ML-DSA root and intermediate.
func NewCA(t testing.TB) *CA {
	t.Helper()
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	intermediateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return NewCAWithKeys(t, rootKey, intermediateKey)
}

// NewCAWithKeys creates a CA with the given root and intermediate keys.
func NewCAWithKeys(t testing.TB, rootKey, intermediateKey crypto.Signer) *CA {
	t.Helper()
	now := time.Now()
	rootCert := createCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, rootKey.Public(), rootKey)
	intermediate := createCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test CA intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, rootCert, intermediateKey.Public(), rootKey)
	return &CA{
		Root:            rootCert,
		Intermediates:   []*x509.Certificate{intermediate},
		IntermediateKey: intermediateKey,
	}
}

// Issue returns a certificate for foo@example.com with the issuer
// https://issuer.example.com. It's backdated by one minute. Use modify to change
// the certificate template, or set it to nil.
func (ca *CA) Issue(t testing.TB, pub crypto.PublicKey, modify func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	issuer, err := asn1.MarshalWithParams("https://issuer.example.com", "utf8")
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(3),
		EmailAddresses: []string{"foo@example.com"},
		NotBefore:      now.Add(-time.Minute),
		NotAfter:       now.Add(10 * time.Minute),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: []pkix.Extension{{
			Id:    certificate.OIDIssuerV2,
			Value: issuer,
		}},
	}
	if modify != nil {
		modify(template)
	}
	return createCertificate(t, template, ca.Intermediates[0], pub, ca.IntermediateKey)
}

// createCertificate creates a certificate. It's self-signed if parent is nil.
func createCertificate(t testing.TB, template, parent *x509.Certificate, pub crypto.PublicKey, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// TSA is a timestamp authority with an ML-DSA certificate chain. It implements
// http.RoundTripper so that tests can use it without running a server.
type TSA struct {
	root.SigstoreTimestampingAuthority
	RootKey         crypto.Signer
	IntermediateKey crypto.Signer
	LeafKey         crypto.Signer
}

// NewTSA creates a TSA. The certificates are backdated by one minute.
func NewTSA(t testing.TB, uri string) *TSA {
	t.Helper()
	rootCert, rootKey, err := testutils.GenerateMLDSARootCa()
	require.NoError(t, err)
	intermediate, intermediateKey, err := testutils.GenerateMLDSASubordinateCa(rootCert, rootKey)
	require.NoError(t, err)
	leaf, leafKey, err := testutils.GenerateMLDSALeafCert(intermediate, intermediateKey)
	require.NoError(t, err)
	return &TSA{
		Root:            rootCert,
		Intermediates:   []*x509.Certificate{intermediate},
		Leaf:            leaf,
		URI:             uri,
		RootKey:         rootKey,
		IntermediateKey: intermediateKey,
		LeafKey:         leafKey,
	}
}

// Timestamp returns a timestamp response for the signature at the given time.
func (tsa *TSA) Timestamp(t testing.TB, signature []byte, at time.Time) []byte {
	t.Helper()
	hash := crypto.SHA256.New()
	hash.Write(signature)
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm: crypto.SHA256,
		HashedMessage: hash.Sum(nil),
		Time:          at,
		Policy:        tsx509.PolicyOIDPQC,
	}).CreateResponseWithOpts(tsa.Leaf, tsa.LeafKey, crypto.SHA512)
	require.NoError(t, err)
	return resp
}

// RoundTrip handles an RFC 3161 request using the current time.
func (tsa *TSA) RoundTrip(httpReq *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(httpReq.Body)
	if err != nil {
		return nil, err
	}
	req, err := timestamp.ParseRequest(body)
	if err != nil {
		return nil, err
	}
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm: req.HashAlgorithm,
		HashedMessage: req.HashedMessage,
		Time:          time.Now(),
		Policy:        tsx509.PolicyOIDPQC,
	}).CreateResponseWithOpts(tsa.Leaf, tsa.LeafKey, crypto.SHA512)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(bytes.NewReader(resp))}, nil
}
