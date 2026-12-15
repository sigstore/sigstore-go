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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/iotest"
	"time"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func Test_Bundle(t *testing.T) {
	content := &PlainData{Data: []byte("qwerty")}
	opts := BundleOptions{}

	// Test requiring Keypair
	bundle, err := Bundle(content, nil, opts)
	assert.Nil(t, bundle)
	assert.NotNil(t, err)

	// Test minimal happy path
	keypair, err := NewEphemeralKeypair(nil)
	assert.Nil(t, err)
	bundle, err = Bundle(content, keypair, opts)
	assert.NotNil(t, bundle)
	assert.Nil(t, err)

	pubKeyPem, err := keypair.GetPublicKeyPem()
	assert.NoError(t, err)
	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(pubKeyPem))
	assert.NoError(t, err)
	opts.TrustedRoot = trustedPublicKeyMaterial(pubKey)

	// Test signing and verification succeeds
	bundle, err = Bundle(content, keypair, opts)
	assert.NotNil(t, bundle)
	assert.Nil(t, err)
}

type nonExpiringVerifier struct {
	signature.Verifier
}

func (*nonExpiringVerifier) ValidAtTime(_ time.Time) bool {
	return true
}

func trustedPublicKeyMaterial(pk crypto.PublicKey, opts ...signature.LoadOption) *root.TrustedPublicKeyMaterial {
	return root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
		verifier, err := signature.LoadDefaultVerifier(pk, opts...)
		if err != nil {
			return nil, err
		}
		return &nonExpiringVerifier{verifier}, nil
	})
}

type ctxKey struct{}

// recordingTransport records the path, User-Agent and ctxKey context value of
// each request, then sends it with base (http.DefaultTransport if nil).
type recordingTransport struct {
	base       http.RoundTripper
	paths      []string
	userAgents []string
	values     []any
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.paths = append(r.paths, req.URL.Path)
	r.userAgents = append(r.userAgents, req.Header.Get("User-Agent"))
	r.values = append(r.values, req.Context().Value(ctxKey{}))
	if r.base == nil {
		return http.DefaultTransport.RoundTrip(req)
	}
	return r.base.RoundTrip(req)
}

func Test_BundleTransportAndContext(t *testing.T) {
	rekorV1Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		created, err := (&mockRekor{}).CreateLogEntryContext(context.Background(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", created.ETag)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(created.Payload)
	}))
	defer rekorV1Server.Close()
	rekorV2Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tle, err := (&mockRekorV2{}).Add(context.Background(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		body, err := protojson.Marshal(tle)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(body)
	}))
	defer rekorV2Server.Close()

	ctx := context.WithValue(context.Background(), ctxKey{}, "caller")
	content := &PlainData{Data: []byte("hello world")}

	t.Run("fulcio and tsa", func(t *testing.T) {
		fulcioTransport := &recordingTransport{base: &mockFulcio{}}
		tsaTransport := &recordingTransport{base: &mockTSAClient{}}
		keypair, err := NewEphemeralKeypair(nil)
		assert.NoError(t, err)

		_, err = Bundle(content, keypair, BundleOptions{
			CertificateProvider: NewFulcio(&FulcioOptions{BaseURL: "https://fulcio.example.com", Transport: fulcioTransport}),
			CertificateProviderOptions: &CertificateProviderOptions{
				IDToken: "idtoken.eyJzdWIiOiJzdWJqZWN0In0K.stuff", // #nosec G101
			},
			TimestampAuthorities: []*TimestampAuthority{NewTimestampAuthority(&TimestampAuthorityOptions{URL: "https://tsa.example.com/api/v1/timestamp", Transport: tsaTransport})},
			Context:              ctx,
		})
		assert.NoError(t, err)
		assert.Equal(t, []string{"/api/v2/signingCert"}, fulcioTransport.paths)
		assert.Equal(t, []any{"caller"}, fulcioTransport.values)
		assert.Equal(t, []string{"/api/v1/timestamp"}, tsaTransport.paths)
		assert.Equal(t, []any{"caller"}, tsaTransport.values)
	})

	for _, tc := range []struct {
		name      string
		url       string
		version   uint32
		entryPath string
	}{
		{"rekor v1", rekorV1Server.URL, rekorV1, "/api/v1/log/entries"},
		{"rekor v2", rekorV2Server.URL, rekorV2, "/api/v2/log/entries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rekorTransport := &recordingTransport{}
			keypair, err := NewEphemeralKeypair(nil)
			assert.NoError(t, err)

			_, err = Bundle(content, keypair, BundleOptions{
				TransparencyLogs: []Transparency{NewRekor(&RekorOptions{BaseURL: tc.url, Version: tc.version, Transport: rekorTransport})},
				Context:          ctx,
			})
			assert.NoError(t, err)
			assert.Equal(t, []string{tc.entryPath}, rekorTransport.paths)
			assert.Equal(t, []string{userAgent("")}, rekorTransport.userAgents)
			assert.Equal(t, []any{"caller"}, rekorTransport.values)
		})
	}
}

func Test_Bundle_DataReader(t *testing.T) {
	algs := []struct {
		name     string
		alg      protocommon.PublicKeyDetails
		loadOpts []signature.LoadOption
	}{
		{"ECDSA P-256", protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256, nil},
		{"ECDSA P-384", protocommon.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384, nil},
		{"Ed25519ph", protocommon.PublicKeyDetails_PKIX_ED25519_PH, []signature.LoadOption{options.WithED25519ph()}},
	}

	payload := []byte("streaming payload content")
	for _, tc := range algs {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := NewEphemeralKeypair(&EphemeralKeypairOptions{Algorithm: tc.alg})
			require.NoError(t, err)

			b, err := Bundle(&PlainData{DataReader: bytes.NewReader(payload)}, kp, BundleOptions{
				TrustedRoot: trustedPublicKeyMaterial(kp.GetPublicKey(), tc.loadOpts...),
			})
			require.NoError(t, err)
			require.NotNil(t, b.GetMessageSignature())
		})
	}

	t.Run("pure Ed25519 falls back to buffering", func(t *testing.T) {
		kp, err := NewEphemeralKeypair(&EphemeralKeypairOptions{Algorithm: protocommon.PublicKeyDetails_PKIX_ED25519})
		require.NoError(t, err)

		b, err := Bundle(&PlainData{DataReader: bytes.NewReader(payload)}, kp, BundleOptions{})
		require.NoError(t, err)
		require.NotNil(t, b.GetMessageSignature())

		verifier, err := signature.LoadED25519Verifier(kp.GetPublicKey().(ed25519.PublicKey))
		require.NoError(t, err)
		err = verifier.VerifySignature(bytes.NewReader(b.GetMessageSignature().GetSignature()), bytes.NewReader(payload))
		require.NoError(t, err)
	})

	t.Run("empty DataReader", func(t *testing.T) {
		kp, err := NewEphemeralKeypair(nil)
		require.NoError(t, err)

		b, err := Bundle(&PlainData{DataReader: bytes.NewReader(nil)}, kp, BundleOptions{
			TrustedRoot: trustedPublicKeyMaterial(kp.GetPublicKey()),
		})
		require.NoError(t, err)
		emptySum := sha256.Sum256(nil)
		assert.Equal(t, emptySum[:], b.GetMessageSignature().GetMessageDigest().GetDigest())
	})

	t.Run("reader error is propagated", func(t *testing.T) {
		kp, err := NewEphemeralKeypair(nil)
		require.NoError(t, err)

		_, err = Bundle(&PlainData{DataReader: iotest.ErrReader(assert.AnError)}, kp, BundleOptions{})
		require.ErrorIs(t, err, assert.AnError)
	})

	t.Run("legacy keypair without DigestKeypair", func(t *testing.T) {
		ephemeral, err := NewEphemeralKeypair(nil)
		require.NoError(t, err)
		kp := struct{ Keypair }{ephemeral}
		opts := BundleOptions{TrustedRoot: trustedPublicKeyMaterial(ephemeral.GetPublicKey())}

		b, err := Bundle(&PlainData{Data: payload}, kp, opts)
		require.NoError(t, err)
		require.NotNil(t, b.GetMessageSignature())

		b, err = Bundle(&DSSEData{Data: payload, PayloadType: "text/plain"}, kp, BundleOptions{})
		require.NoError(t, err)
		require.NotNil(t, b.GetDsseEnvelope())

		b, err = Bundle(&PlainData{DataReader: bytes.NewReader(payload)}, kp, opts)
		require.NoError(t, err)
		require.NotNil(t, b.GetMessageSignature())
	})

	t.Run("legacy content without StreamingContent", func(t *testing.T) {
		kp, err := NewEphemeralKeypair(nil)
		require.NoError(t, err)
		content := struct{ Content }{&PlainData{Data: payload}}

		b, err := Bundle(content, kp, BundleOptions{
			TrustedRoot: trustedPublicKeyMaterial(kp.GetPublicKey()),
		})
		require.NoError(t, err)
		require.NotNil(t, b.GetMessageSignature())
	})
}
