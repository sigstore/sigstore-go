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
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSAKeypair_Generate(t *testing.T) {
	keypair, err := NewMLDSAKeypair()
	assert.NoError(t, err)
	assert.NotNil(t, keypair)
	assert.NotNil(t, keypair.privKey)
	assert.NotEmpty(t, keypair.hint)
}

func TestMLDSAKeypair_Properties(t *testing.T) {
	keypair, err := NewMLDSAKeypair()
	assert.NoError(t, err)

	assert.Equal(t, protocommon.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, keypair.GetHashAlgorithm())
	assert.Equal(t, protocommon.PublicKeyDetails_ML_DSA_44, keypair.GetSigningAlgorithm())
	assert.Equal(t, "ML-DSA-44", keypair.GetKeyAlgorithm())
	assert.NotEmpty(t, keypair.GetHint())
	assert.NotNil(t, keypair.GetPublicKey())

	pemStr, err := keypair.GetPublicKeyPem()
	assert.NoError(t, err)
	assert.True(t, strings.HasPrefix(pemStr, "-----BEGIN PUBLIC KEY-----"))
	assert.True(t, strings.Contains(pemStr, "-----END PUBLIC KEY-----"))

	block, _ := pem.Decode([]byte(pemStr))
	require.NotNil(t, block)
	parsedPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	mldsaPub, ok := parsedPub.(*mldsa.PublicKey)
	require.True(t, ok)
	assert.True(t, mldsaPub.Equal(keypair.GetPublicKey()))
}

func TestMLDSAKeypair_Sign(t *testing.T) {
	keypair, err := NewMLDSAKeypair()
	assert.NoError(t, err)

	data := []byte("test data to sign")
	sig, retData, err := keypair.SignData(context.Background(), data)
	assert.NoError(t, err)
	assert.Equal(t, data, retData)
	assert.NotEmpty(t, sig)

	pubKey := keypair.GetPublicKey().(*mldsa.PublicKey)
	err = mldsa.Verify(pubKey, data, sig, nil)
	assert.NoError(t, err)

	_, err = Bundle(&PlainData{Data: data}, keypair, BundleOptions{})
	assert.ErrorContains(t, err, "ML-DSA keys are not supported for v0.3 bundles")
}

func TestNewMLDSAKeypair_WithMLDSAParameters(t *testing.T) {
	for _, tc := range []struct {
		params    mldsa.Parameters
		algorithm protocommon.PublicKeyDetails
		name      string
	}{
		{mldsa.MLDSA44(), protocommon.PublicKeyDetails_ML_DSA_44, "ML-DSA-44"},
		{mldsa.MLDSA65(), protocommon.PublicKeyDetails_ML_DSA_65, "ML-DSA-65"},
		{mldsa.MLDSA87(), protocommon.PublicKeyDetails_ML_DSA_87, "ML-DSA-87"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keypair, err := NewMLDSAKeypair(WithMLDSAParameters(tc.params))
			require.NoError(t, err)
			assert.Equal(t, tc.algorithm, keypair.GetSigningAlgorithm())
			assert.Equal(t, tc.name, keypair.GetKeyAlgorithm())
			pubKey := keypair.GetPublicKey().(*mldsa.PublicKey)
			assert.Equal(t, tc.params, pubKey.Parameters())

			data := []byte("test data to sign")
			sig, _, err := keypair.SignData(context.Background(), data)
			require.NoError(t, err)
			assert.NoError(t, mldsa.Verify(pubKey, data, sig, nil))
		})
	}

	_, err := NewMLDSAKeypair(WithMLDSAParameters(mldsa.Parameters{}))
	assert.ErrorContains(t, err, "unsupported ML-DSA parameter set")
}
