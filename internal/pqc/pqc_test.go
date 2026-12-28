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

package pqc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignedMessage(t *testing.T) {
	// Generated with openssl:
	// (printf 'sigstore.dev/v1\0'; printf 'hello world' | openssl dgst -sha256 -binary | openssl dgst -sha256 -binary) | xxd -p
	want := "73696773746f72652e6465762f763100bc62d4b80d9e36da29c16c5d4d9f11731f36052c72401a76c23c0fb5a9b74423"
	got := SignedMessage(sha256.Sum256([]byte("hello world")))
	assert.Equal(t, want, hex.EncodeToString(got))
}

func TestVerifySignature(t *testing.T) {
	message := SignedMessage(sha256.Sum256([]byte("hello world")))

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			sig, err := key.Sign(rand.Reader, message, nil)
			require.NoError(t, err)
			require.NoError(t, VerifySignature(key.Public(), message, sig))

			assert.ErrorContains(t, VerifySignature(key.Public(), message[1:], sig), "invalid ML-DSA signature")
			assert.ErrorContains(t, VerifySignature(key.Public(), message, sig[1:]), "signature length")

			withContext, err := key.Sign(rand.Reader, message, &mldsa.Options{Context: "context"})
			require.NoError(t, err)
			assert.ErrorContains(t, VerifySignature(key.Public(), message, withContext), "invalid ML-DSA signature")
		})
	}
}

func TestValidatePublicKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, err = ValidatePublicKey(ecKey.Public())
	assert.ErrorContains(t, err, "must be an ML-DSA public key")
	_, err = ValidatePublicKey(nil)
	assert.ErrorContains(t, err, "must be an ML-DSA public key")
	_, err = ValidatePublicKey((*mldsa.PublicKey)(nil))
	assert.Error(t, err)
	_, err = ValidatePublicKey(&mldsa.PublicKey{})
	assert.Error(t, err)
}

func TestValidateCodeSigningCertificate(t *testing.T) {
	codeSigning := []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
		want string
	}{
		{"digital signature", &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: codeSigning}, ""},
		{"several usages", &x509.Certificate{
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning},
		}, ""},
		{"no key usage", &x509.Certificate{ExtKeyUsage: codeSigning}, ""},
		{"other key usage", &x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment, ExtKeyUsage: codeSigning}, "must allow digital signatures"},
		{"CA", &x509.Certificate{IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: codeSigning}, "must not be a CA certificate"},
		{"no extended key usage", &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, "must have the code signing extended key usage"},
		{"other extended key usage", &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, "must have the code signing extended key usage"},
		{"any extended key usage", &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}, "must have the code signing extended key usage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCodeSigningCertificate(tc.cert)
			if tc.want != "" {
				assert.ErrorContains(t, err, tc.want)
				return
			}
			assert.NoError(t, err)
		})
	}
}
