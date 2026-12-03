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
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	pbrekor "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubKeypair struct {
	pub crypto.PublicKey
	sig []byte
}

func (s *stubKeypair) GetHashAlgorithm() protocommon.HashAlgorithm {
	return protocommon.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
}
func (s *stubKeypair) GetSigningAlgorithm() protocommon.PublicKeyDetails {
	return protocommon.PublicKeyDetails_ML_DSA_44
}
func (s *stubKeypair) GetHint() []byte                  { return nil }
func (s *stubKeypair) GetKeyAlgorithm() string          { return "ML-DSA-44" }
func (s *stubKeypair) GetPublicKey() crypto.PublicKey   { return s.pub }
func (s *stubKeypair) GetPublicKeyPem() (string, error) { return "", nil }
func (s *stubKeypair) SignData(_ context.Context, data []byte) ([]byte, []byte, error) {
	return s.sig, data, nil
}

func TestOIDCCredential(t *testing.T) {
	cred := &OIDCCredential{Token: "test-token"}
	digest := sha256.Sum256([]byte("artifact"))

	req, err := cred.ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)
	require.NotNil(t, req)
	assert.Equal(t, digest[:], req.Message)
	require.NotNil(t, req.GetOidc())
	assert.Equal(t, "test-token", req.GetOidc().Token)

	emptyCred := &OIDCCredential{}
	_, err = emptyCred.ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "OIDC token must not be empty")

	_, err = cred.ToIdentityRequestV001(context.Background(), []byte("not-32-bytes"))
	assert.ErrorContains(t, err, "message digest must be a 32-byte SHA-256 digest")
}

func TestPublicKeyCredential(t *testing.T) {
	keypair, err := NewMLDSAKeypair()
	require.NoError(t, err)
	expectedRawPub := keypair.GetPublicKey().(*mldsa.PublicKey).Bytes()

	ctxDigest := sha256.Sum256([]byte("test-context"))
	cred := &PublicKeyCredential{
		Keypair: keypair,
		Context: ctxDigest[:],
	}
	digest := sha256.Sum256([]byte("artifact"))

	req, err := cred.ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)
	require.NotNil(t, req)
	assert.Equal(t, digest[:], req.Message)
	pk := req.GetPublicKey()
	require.NotNil(t, pk)
	assert.Equal(t, pbrekor.PublicKeyCredential_ML_DSA_44, pk.Algorithm)
	assert.Equal(t, expectedRawPub, pk.PublicKey)
	assert.Len(t, pk.PublicKey, mldsa.MLDSA44().PublicKeySize())
	assert.Len(t, pk.Signature, mldsa.MLDSA44().SignatureSize())
	assert.Equal(t, ctxDigest[:], pk.Context)

	// Verify the raw public key and signature in the request
	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pk.PublicKey)
	require.NoError(t, err)

	leafOwnerHash := sha256.Sum256(pk.PublicKey)
	doubleHash := sha256.Sum256(digest[:])
	k1 := sha256.Sum256([]byte("context"))
	kDoubleHash := sha256.Sum256(k1[:])
	vDoubleHash := sha256.Sum256(ctxDigest[:])
	expectedMsg := append([]byte("c2sp.org/identity-transparency"), 0x00, 0x01, 0x02)
	expectedMsg = append(expectedMsg, leafOwnerHash[:]...)
	expectedMsg = append(expectedMsg, doubleHash[:]...)
	expectedMsg = append(expectedMsg, kDoubleHash[:]...)
	expectedMsg = append(expectedMsg, vDoubleHash[:]...)
	assert.NoError(t, mldsa.Verify(mldsaPub, expectedMsg, pk.Signature, nil))

	// Without context
	noCtxReq, err := (&PublicKeyCredential{Keypair: keypair}).ToIdentityRequestV001(context.Background(), digest[:])
	require.NoError(t, err)
	assert.Equal(t, pbrekor.PublicKeyCredential_ML_DSA_44, noCtxReq.GetPublicKey().Algorithm)
	assert.Empty(t, noCtxReq.GetPublicKey().Context)
	noCtxMsg := append([]byte("c2sp.org/identity-transparency"), 0x00, 0x01, 0x02)
	noCtxMsg = append(noCtxMsg, leafOwnerHash[:]...)
	noCtxMsg = append(noCtxMsg, doubleHash[:]...)
	assert.NoError(t, mldsa.Verify(mldsaPub, noCtxMsg, noCtxReq.GetPublicKey().Signature, nil))

	nilCred := &PublicKeyCredential{}
	_, err = nilCred.ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "keypair must not be nil")

	_, err = cred.ToIdentityRequestV001(context.Background(), []byte("not-32-bytes"))
	assert.ErrorContains(t, err, "message digest must be a 32-byte SHA-256 digest")

	badCtxCred := &PublicKeyCredential{
		Keypair: keypair,
		Context: []byte("not-32-bytes"),
	}
	_, err = badCtxCred.ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "context must be a 32-byte SHA-256 digest")

	ecdsaKeypair, err := NewEphemeralKeypair(nil)
	require.NoError(t, err)
	nonMLDSACred := &PublicKeyCredential{
		Keypair: ecdsaKeypair,
	}
	_, err = nonMLDSACred.ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "public key must be an ML-DSA-44 key")

	var typedNilMLDSA *mldsa.PublicKey
	_, err = (&PublicKeyCredential{Keypair: &stubKeypair{pub: typedNilMLDSA}}).ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "public key must be an ML-DSA-44 key")

	_, err = (&PublicKeyCredential{Keypair: &stubKeypair{pub: &mldsa.PublicKey{}}}).ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "public key must be an ML-DSA-44 key")

	mldsa65Priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	_, err = (&PublicKeyCredential{Keypair: &stubKeypair{pub: mldsa65Priv.PublicKey()}}).ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "public key must be an ML-DSA-44 key")

	_, err = (&PublicKeyCredential{Keypair: &stubKeypair{pub: keypair.GetPublicKey(), sig: []byte("short")}}).ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "signature must be 2420 bytes for ML-DSA-44")

	oversizedSig := make([]byte, mldsa.MLDSA44().SignatureSize()+1)
	_, err = (&PublicKeyCredential{Keypair: &stubKeypair{pub: keypair.GetPublicKey(), sig: oversizedSig}}).ToIdentityRequestV001(context.Background(), digest[:])
	assert.ErrorContains(t, err, "signature must be 2420 bytes for ML-DSA-44")
}
