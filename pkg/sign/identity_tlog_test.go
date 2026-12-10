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

package sign

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/formats/proof"
)

func TestIdentityRekorAPIVersions_SelectServices(t *testing.T) {
	now := time.Now()
	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02,
		nil,
		nil,
		[]root.Service{
			{
				URL:                 "https://rekor-v2.example.com",
				MajorAPIVersion:     2,
				ValidityPeriodStart: now.Add(-time.Hour),
				Operator:            "sigstore.dev",
			},
			{
				URL:                 "https://identity-rekor-v3.example.com",
				MajorAPIVersion:     3,
				ValidityPeriodStart: now.Add(-time.Hour),
				Operator:            "sigstore.dev",
			},
		},
		root.ServiceConfiguration{
			Selector: prototrustroot.ServiceSelector_ANY,
		},
		nil,
		root.ServiceConfiguration{},
	)
	require.NoError(t, err)

	// RekorAPIVersions must select only v1/v2 services and ignore v3 identity logs.
	rekorServices, err := root.SelectServices(sc.RekorLogURLs(), sc.RekorLogURLsConfig(), RekorAPIVersions, now)
	require.NoError(t, err)
	require.Len(t, rekorServices, 1)
	assert.Equal(t, "https://rekor-v2.example.com", rekorServices[0].URL)
	assert.Equal(t, uint32(2), rekorServices[0].MajorAPIVersion)

	// IdentityRekorAPIVersions must select only v3 identity logs.
	identityServices, err := root.SelectServices(sc.RekorLogURLs(), sc.RekorLogURLsConfig(), IdentityRekorAPIVersions, now)
	require.NoError(t, err)
	require.Len(t, identityServices, 1)
	assert.Equal(t, "https://identity-rekor-v3.example.com", identityServices[0].URL)
	assert.Equal(t, uint32(3), identityServices[0].MajorAPIVersion)
}

func TestIdentityRekorClient_Success(t *testing.T) {
	tlogProof := proof.TLogProof{
		Index:      1,
		Hashes:     [][32]byte{{}},
		Checkpoint: []byte("mock-checkpoint"),
		ExtraData:  []byte("issuer:https://example.com\nidentity:foo@bar.com"),
	}
	tlogProofBytes := tlogProof.Marshal()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v2/log/entries", r.URL.Path)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Contains(t, r.Header.Get("User-Agent"), "custom-ua")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(tlogProofBytes)
	}))
	defer server.Close()

	// Pass URL with trailing slash to exercise URL joining
	client := NewIdentityRekorClient(
		server.URL+"/",
		WithIdentityRekorTimeout(5*time.Second),
		WithIdentityRekorRetries(1),
		WithIdentityRekorUserAgent("custom-ua"),
		WithIdentityRekorTransport(http.DefaultTransport),
	)
	cred := &OIDCCredential{Token: "test-token"}
	digest := sha256.Sum256([]byte("artifact"))
	req, err := cred.ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)

	pbProof, err := client.GetIdentityTransparencyLogEntry(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, pbProof)
	assert.Equal(t, tlogProofBytes, pbProof.Proof)

	// Duplicate entry responses return HTTP 200 OK with a tlog-proof
	var gotBody []byte
	dupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var readErr error
		gotBody, readErr = io.ReadAll(r.Body)
		assert.NoError(t, readErr)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tlogProofBytes)
	}))
	defer dupServer.Close()

	keypair, err := NewMLDSAKeypair()
	require.NoError(t, err)
	pkReq, err := (&PublicKeyCredential{Keypair: keypair}).ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)

	dupClient := NewIdentityRekorClient(dupServer.URL)
	pbProof, err = dupClient.GetIdentityTransparencyLogEntry(context.Background(), pkReq)
	require.NoError(t, err)
	assert.Equal(t, tlogProofBytes, pbProof.Proof)

	var wireReq struct {
		Message   []byte `json:"message"`
		PublicKey struct {
			PublicKey []byte `json:"publicKey"`
			Algorithm string `json:"algorithm"`
			Signature []byte `json:"signature"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(gotBody, &wireReq))
	assert.Equal(t, pkReq.Message, wireReq.Message)
	assert.Equal(t, "ML_DSA_44", wireReq.PublicKey.Algorithm)
	assert.Equal(t, keypair.GetPublicKey().(*mldsa.PublicKey).Bytes(), wireReq.PublicKey.PublicKey)
	assert.Len(t, wireReq.PublicKey.PublicKey, mldsa.MLDSA44().PublicKeySize())
	assert.Equal(t, pkReq.GetPublicKey().Signature, wireReq.PublicKey.Signature)
}

func TestIdentityRekorClient_ErrorHandling(t *testing.T) {
	statusCode := http.StatusInternalServerError
	respPayload := []byte("internal error")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusCode == http.StatusTemporaryRedirect {
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write(respPayload)
	}))
	defer server.Close()

	client := NewIdentityRekorClient(server.URL)
	cred := &OIDCCredential{Token: "test-token"}
	digest := sha256.Sum256([]byte("artifact"))
	req, err := cred.ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)

	pbProof, err := client.GetIdentityTransparencyLogEntry(context.Background(), req)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected status code 500")
	assert.Nil(t, pbProof)

	// Redirects must not be followed
	statusCode = http.StatusTemporaryRedirect
	_, err = client.GetIdentityTransparencyLogEntry(context.Background(), req)
	assert.ErrorContains(t, err, "unexpected status code 307")

	// Scheme-less URL must be rejected
	schemeLessClient := NewIdentityRekorClient("rekor.sigstore.dev")
	_, err = schemeLessClient.GetIdentityTransparencyLogEntry(context.Background(), req)
	assert.ErrorContains(t, err, "base URL must include http:// or https:// scheme and host")

	// Malformed proof response on 201 Created
	statusCode = http.StatusCreated
	respPayload = []byte("not-a-valid-tlog-proof")
	_, err = client.GetIdentityTransparencyLogEntry(context.Background(), req)
	assert.ErrorContains(t, err, "failed to parse tlog proof")

	_, err = client.GetIdentityTransparencyLogEntry(context.Background(), nil)
	assert.ErrorContains(t, err, "request must not be nil")
}
