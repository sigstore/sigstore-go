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
	"crypto/x509"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/root"
	tsx509 "github.com/sigstore/timestamp-authority/v2/pkg/x509"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
	"github.com/stretchr/testify/require"
)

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
