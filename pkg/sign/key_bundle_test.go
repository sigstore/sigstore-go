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
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"io"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/internal/pqc"
	"github.com/sigstore/sigstore-go/internal/pqctest"
	verifyBundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var mldsaParams = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

func newTestMLDSAKeypair(t *testing.T, params mldsa.Parameters) *MLDSAKeypair {
	t.Helper()
	keypair, err := NewMLDSAKeypair(WithMLDSAParameters(params))
	require.NoError(t, err)
	return keypair
}

// prehashingKeypair signs a hash of the data instead of the data itself.
type prehashingKeypair struct {
	*MLDSAKeypair
}

func (k *prehashingKeypair) SignData(ctx context.Context, data []byte) ([]byte, []byte, error) {
	digest := sha256.Sum256(data)
	return k.MLDSAKeypair.SignData(ctx, digest[:])
}

func TestKeyBundle(t *testing.T) {
	artifact := []byte("hello world")
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	payloadType := "application/vnd.in-toto+json"
	tsa := NewTimestampAuthority(&TimestampAuthorityOptions{Transport: &mockTSAClient{}})

	for _, params := range mldsaParams {
		for _, tc := range []struct {
			name       string
			content    Content
			signedData []byte
			tsas       []*TimestampAuthority
		}{
			{name: "artifact", content: &PlainData{Data: artifact}, signedData: artifact},
			{name: "artifact with timestamps", content: &PlainData{Data: artifact}, signedData: artifact, tsas: []*TimestampAuthority{tsa, tsa}},
			{name: "DSSE", content: &DSSEData{Data: statement, PayloadType: payloadType}, signedData: dsse.PAE(payloadType, statement)},
			{name: "DSSE with timestamp", content: &DSSEData{Data: statement, PayloadType: payloadType}, signedData: dsse.PAE(payloadType, statement), tsas: []*TimestampAuthority{tsa}},
		} {
			t.Run(params.String()+" "+tc.name, func(t *testing.T) {
				keypair := newTestMLDSAKeypair(t, params)
				b, err := KeyBundle(tc.content, keypair, KeyBundleOptions{TimestampAuthorities: tc.tsas})
				require.NoError(t, err)

				bv2, err := verifyBundle.NewBundleV2(b)
				require.NoError(t, err)
				assert.True(t, bv2.HasPublicKey())
				signature, err := bv2.Signature()
				require.NoError(t, err)
				assert.NoError(t, pqc.VerifySignature(keypair.GetPublicKey(), pqc.SignedMessage(sha256.Sum256(tc.signedData)), signature))

				timestamps, err := bv2.Timestamps()
				require.NoError(t, err)
				assert.Len(t, timestamps, len(tc.tsas))

				if d, ok := tc.content.(*DSSEData); ok {
					assert.Equal(t, d.Data, b.GetPayload().GetPayload())
					assert.Equal(t, d.PayloadType, b.GetPayload().GetPayloadType())
				} else {
					assert.Nil(t, b.GetPayload())
				}
			})
		}
	}
}

// The same content can be signed with a classical key and an ML-DSA key, if the
// reader is rewound in between.
func TestKeyBundle_ReusedReader(t *testing.T) {
	artifact := []byte("hello world")
	reader := bytes.NewReader(artifact)
	content := &PlainData{DataReader: reader}
	classicalKeypair, err := NewEphemeralKeypair(nil)
	require.NoError(t, err)
	v1Bundle, err := Bundle(content, classicalKeypair, BundleOptions{})
	require.NoError(t, err)
	digest := sha256.Sum256(artifact)
	assert.Equal(t, digest[:], v1Bundle.GetMessageSignature().GetMessageDigest().GetDigest())

	keypair := newTestMLDSAKeypair(t, mldsa.MLDSA44())
	_, err = KeyBundle(content, keypair, KeyBundleOptions{})
	assert.ErrorContains(t, err, "DataReader has already been read")

	_, err = reader.Seek(0, io.SeekStart)
	require.NoError(t, err)
	b, err := KeyBundle(content, keypair, KeyBundleOptions{})
	require.NoError(t, err)
	signature := b.GetVerificationMaterial().GetPublicKey().GetSignature().GetSignature()
	assert.NoError(t, pqc.VerifySignature(keypair.GetPublicKey(), pqc.SignedMessage(digest), signature))
}

func TestKeyBundle_Errors(t *testing.T) {
	content := &PlainData{Data: []byte("hello world")}
	keypair := newTestMLDSAKeypair(t, mldsa.MLDSA65())
	classicalKeypair, err := NewEphemeralKeypair(nil)
	require.NoError(t, err)
	failingTSA := NewTimestampAuthority(&TimestampAuthorityOptions{Transport: &failFirstTSA{}})

	for _, tc := range []struct {
		name    string
		content Content
		keypair Keypair
		opts    KeyBundleOptions
		want    string
	}{
		{name: "nil content", keypair: keypair, want: "content must not be nil"},
		{name: "empty DSSE data", content: &DSSEData{}, keypair: keypair, want: "DSSEData must have non-empty data"},
		{name: "nil keypair", content: content, want: "keypair must not be nil"},
		{name: "classical keypair", content: content, keypair: classicalKeypair, want: "must be an ML-DSA public key"},
		{name: "keypair that hashes the message", content: content, keypair: &prehashingKeypair{keypair}, want: "signature that does not verify"},
		{name: "TSA error", content: content, keypair: keypair, opts: KeyBundleOptions{TimestampAuthorities: []*TimestampAuthority{failingTSA}}, want: "timestamp authority returned 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := KeyBundle(tc.content, tc.keypair, tc.opts)
			assert.ErrorContains(t, err, tc.want)
			assert.Nil(t, b)
		})
	}
}

type tsaMaterial struct {
	root.BaseTrustedMaterial
	authorities []root.TimestampingAuthority
}

func (m *tsaMaterial) TimestampingAuthorities() []root.TimestampingAuthority { return m.authorities }

func TestKeyBundle_TrustedRoot(t *testing.T) {
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	tsaClient := []*TimestampAuthority{NewTimestampAuthority(&TimestampAuthorityOptions{Transport: tsa})}
	untrustedTSA := NewTimestampAuthority(&TimestampAuthorityOptions{Transport: pqctest.NewTSA(t, "https://untrusted.example.com")})
	trustedTSA := &tsaMaterial{authorities: []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority}}
	keypair := newTestMLDSAKeypair(t, mldsa.MLDSA87())
	trustedKey := func(keypair Keypair) root.TrustedMaterial {
		verifier, err := signature.LoadDefaultVerifier(keypair.GetPublicKey())
		require.NoError(t, err)
		return root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(verifier, time.Time{}, time.Time{}))
	}

	for _, tc := range []struct {
		name    string
		tsas    []*TimestampAuthority
		trusted root.TrustedMaterial
		wantErr string
	}{
		{"trusted key", nil, trustedKey(keypair), ""},
		{"other key", nil, trustedKey(newTestMLDSAKeypair(t, mldsa.MLDSA87())), "no matching trusted public key"},
		{"trusted key and TSA", tsaClient, root.TrustedMaterialCollection{trustedKey(keypair), trustedTSA}, ""},
		{"trusted key and untrusted TSA", tsaClient, trustedKey(keypair), "no usable timestamping authorities"},
		{"one of two TSAs untrusted", []*TimestampAuthority{tsaClient[0], untrustedTSA}, root.TrustedMaterialCollection{trustedKey(keypair), trustedTSA}, "threshold not met"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, content := range []Content{
				&PlainData{Data: []byte("hello world")},
				&DSSEData{Data: []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), PayloadType: "application/vnd.in-toto+json"},
			} {
				b, err := KeyBundle(content, keypair, KeyBundleOptions{TimestampAuthorities: tc.tsas, TrustedRoot: tc.trusted})
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					assert.Nil(t, b)
					continue
				}
				require.NoError(t, err)
				assert.NotNil(t, b)
			}
		})
	}
}
