// Copyright 2024 The Sigstore Authors.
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

package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getTSAResponse(reqBytes []byte) (*http.Response, error) {
	req, err := timestamp.ParseRequest(reqBytes)
	if err != nil {
		return nil, err
	}
	return newTSAResponse(req.HashAlgorithm, req.HashedMessage)
}

func newTSAResponse(hashAlgorithm crypto.Hash, hashedMessage []byte) (*http.Response, error) {
	root, rootKey, err := testutils.GenerateRootCa()
	if err != nil {
		return nil, err
	}
	leaf, leafKey, err := testutils.GenerateLeafCert(root, rootKey)
	if err != nil {
		return nil, err
	}
	tsBytes, err := (&timestamp.Timestamp{
		HashAlgorithm: hashAlgorithm,
		HashedMessage: hashedMessage,
		Time:          time.Now(),
		Policy:        asn1.ObjectIdentifier{1, 2, 3, 4},
	}).CreateResponseWithOpts(leaf, leafKey, crypto.SHA256)
	if err != nil {
		return nil, err
	}

	response := &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(bytes.NewReader(tsBytes)),
	}

	return response, nil
}

type mockTSAClient struct{}

func (m *mockTSAClient) RoundTrip(req *http.Request) (*http.Response, error) {
	reqBytes, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	return getTSAResponse(reqBytes)
}

type failFirstTSA struct {
	Count    int
	Attempts int
}

func (f *failFirstTSA) RoundTrip(req *http.Request) (*http.Response, error) {
	f.Attempts++
	if f.Count <= 0 {
		f.Count++
		response := &http.Response{
			StatusCode: 500,
			Body:       io.NopCloser(bytes.NewReader([]byte("internal error"))),
		}
		return response, nil
	}
	reqBytes, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	return getTSAResponse(reqBytes)
}

// errorFirstTSA returns a transport error on the first attempt and succeeds
// afterwards. Reading the request body on the retry verifies that the body
// was replayed.
type errorFirstTSA struct {
	Attempts int
}

func (e *errorFirstTSA) RoundTrip(req *http.Request) (*http.Response, error) {
	e.Attempts++
	if e.Attempts == 1 {
		return nil, errors.New("connection reset by peer")
	}
	reqBytes, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	return getTSAResponse(reqBytes)
}

// capturingTSA records the parsed RFC 3161 request before answering it.
type capturingTSA struct {
	Request *timestamp.Request
}

func (c *capturingTSA) RoundTrip(req *http.Request) (*http.Response, error) {
	reqBytes, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	c.Request, err = timestamp.ParseRequest(reqBytes)
	if err != nil {
		return nil, err
	}

	return getTSAResponse(reqBytes)
}

func Test_GetTimestampRequest(t *testing.T) {
	signature := []byte("somestuff")
	expectedHash := sha256.Sum256(signature)

	for _, tc := range []struct {
		name                string
		requestCertificates bool
	}{
		{name: "default omits certReq", requestCertificates: false},
		{name: "RequestCertificates sets certReq", requestCertificates: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &capturingTSA{}
			tsa := NewTimestampAuthority(&TimestampAuthorityOptions{
				Transport:           client,
				RequestCertificates: tc.requestCertificates,
			})

			resp, err := tsa.GetTimestamp(context.Background(), signature)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotNil(t, client.Request)

			assert.Equal(t, crypto.SHA256, client.Request.HashAlgorithm)
			assert.Equal(t, expectedHash[:], client.Request.HashedMessage)
			assert.Equal(t, tc.requestCertificates, client.Request.Certificates)
		})
	}
}

func Test_GetTimestamp(t *testing.T) {
	// Test happy path
	opts := &TimestampAuthorityOptions{Retries: 1, Transport: &mockTSAClient{}}
	tsa := NewTimestampAuthority(opts)
	ctx := context.Background()
	signature := []byte("somestuff")
	resp, err := tsa.GetTimestamp(ctx, signature)
	assert.NotNil(t, resp)
	assert.Nil(t, err)

	// Test successful retry
	failFirstClient := &failFirstTSA{}
	retryOpts := &TimestampAuthorityOptions{Retries: 1, Transport: failFirstClient}
	retryTSA := NewTimestampAuthority(retryOpts)
	disableBackoff(t, retryTSA.client.Transport)
	resp, err = retryTSA.GetTimestamp(ctx, signature)
	assert.NotNil(t, resp)
	assert.Nil(t, err)
	assert.Equal(t, 2, failFirstClient.Attempts)

	// Test unsuccessful retry; the final response body is included in the error
	failFirstClient.Count = -1
	failFirstClient.Attempts = 0
	resp, err = retryTSA.GetTimestamp(ctx, signature)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, "timestamp authority returned 500: internal error")
	assert.Equal(t, 2, failFirstClient.Attempts)

	// Test that transport errors are retried and the request body is replayed
	errorClient := &errorFirstTSA{}
	errorTSA := NewTimestampAuthority(&TimestampAuthorityOptions{Retries: 1, Transport: errorClient})
	disableBackoff(t, errorTSA.client.Transport)
	resp, err = errorTSA.GetTimestamp(ctx, signature)
	assert.NotNil(t, resp)
	assert.Nil(t, err)
	assert.Equal(t, 2, errorClient.Attempts)

	// Test that zero retries means a single attempt
	noRetryClient := &failFirstTSA{}
	noRetryTSA := NewTimestampAuthority(&TimestampAuthorityOptions{Retries: 0, Transport: noRetryClient})
	resp, err = noRetryTSA.GetTimestamp(ctx, signature)
	assert.Nil(t, resp)
	assert.ErrorContains(t, err, "timestamp authority returned 500")
	assert.Equal(t, 1, noRetryClient.Attempts)
}

// fixedHashTSA returns timestamps for a fixed hash, whatever was requested.
type fixedHashTSA struct {
	hashAlgorithm crypto.Hash
	hashedMessage []byte
}

func (f *fixedHashTSA) RoundTrip(*http.Request) (*http.Response, error) {
	return newTSAResponse(f.hashAlgorithm, f.hashedMessage)
}

func Test_GetTimestamp_ChecksHash(t *testing.T) {
	signature := []byte("somestuff")
	sha256Hash := sha256.Sum256(signature)
	sha512Hash := sha512.Sum512(signature)
	otherHash := sha256.Sum256([]byte("other"))

	for _, tc := range []struct {
		name    string
		tsa     *fixedHashTSA
		wantErr string
	}{
		{"same signature", &fixedHashTSA{crypto.SHA256, sha256Hash[:]}, ""},
		{"other signature", &fixedHashTSA{crypto.SHA256, otherHash[:]}, "timestamp for a different signature"},
		{"other hash algorithm", &fixedHashTSA{crypto.SHA512, sha512Hash[:]}, "timestamp for a different signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := NewTimestampAuthority(&TimestampAuthorityOptions{Transport: tc.tsa}).GetTimestamp(context.Background(), signature)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Nil(t, resp)
				return
			}
			assert.NoError(t, err)
			assert.NotNil(t, resp)
		})
	}
}
