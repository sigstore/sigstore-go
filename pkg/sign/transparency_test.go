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
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	rekortilespb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	rekortileshashedrekord "github.com/sigstore/rekor-tiles/v2/pkg/types/hashedrekord"
	"github.com/sigstore/rekor/pkg/generated/client/entries"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/signature"
	sigdsse "github.com/sigstore/sigstore/pkg/signature/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var envelopeBody []byte

type mockRekor struct{}

func (m *mockRekor) CreateLogEntryContext(_ context.Context, _ *entries.CreateLogEntryParams, _ ...entries.ClientOption) (*entries.CreateLogEntryCreated, error) {
	virtualSigstoreOnce.Do(setupVirtualSigstore)
	if virtualSigstoreErr != nil {
		return nil, virtualSigstoreErr
	}

	leafCert, leafPrivKey, err := virtualSigstore.GenerateLeafCert("identity", "issuer")
	if err != nil {
		return nil, err
	}

	signer, err := signature.LoadSignerVerifier(leafPrivKey, crypto.SHA256)
	if err != nil {
		return nil, err
	}

	dsseSigner, err := dsse.NewEnvelopeSigner(&sigdsse.SignerAdapter{
		SignatureSigner: signer,
		Pub:             leafCert.PublicKey.(*ecdsa.PublicKey),
	})
	if err != nil {
		return nil, err
	}

	envelope, err := dsseSigner.SignPayload(context.Background(), "application/vnd.in-toto+json", envelopeBody)
	if err != nil {
		return nil, err
	}

	signature, err := base64.StdEncoding.DecodeString(envelope.Signatures[0].Sig)
	if err != nil {
		return nil, err
	}

	entry, err := virtualSigstore.GenerateTlogEntry(leafCert, envelope, signature, time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}

	integratedTime := entry.IntegratedTime().Unix()
	logID := hex.EncodeToString([]byte(entry.LogKeyID()))
	logIndex := entry.LogIndex()
	rootHash := "deadbeef"
	treeSize := int64(1)
	payload := map[string]models.LogEntryAnon{
		"asdf": {
			Body:           entry.Body(),
			IntegratedTime: &integratedTime,
			LogID:          &logID,
			LogIndex:       &logIndex,
			Verification: &models.LogEntryAnonVerification{
				InclusionProof: &models.InclusionProof{
					Checkpoint: &rootHash,
					Hashes:     []string{},
					LogIndex:   &logIndex,
					RootHash:   &rootHash,
					TreeSize:   &treeSize,
				},
			},
		},
	}

	created := &entries.CreateLogEntryCreated{ETag: "asdf", Payload: payload}
	return created, nil
}

func (m *mockRekor) GetLogEntryByUUIDContext(_ context.Context, _ *entries.GetLogEntryByUUIDParams, _ ...entries.ClientOption) (*entries.GetLogEntryByUUIDOK, error) {
	return nil, errors.New("not implemented")
}

type mockRekorV2 struct {
	lastEntry any
}

func (m *mockRekorV2) Add(_ context.Context, entry any) (*protorekor.TransparencyLogEntry, error) {
	m.lastEntry = entry
	rootHash := []byte("deadbeef")
	tle := &protorekor.TransparencyLogEntry{
		LogIndex: 0,
		InclusionProof: &protorekor.InclusionProof{
			RootHash: rootHash,
			LogIndex: 0,
			TreeSize: 1,
			Checkpoint: &protorekor.Checkpoint{
				Envelope: string(rootHash),
			},
		},
		CanonicalizedBody: []byte("canonicalized JSON entry"),
	}
	return tle, nil
}

func Test_GetTransparencyLogEntry(t *testing.T) {
	ctx := context.Background()

	// First create a bundle with DSSE content
	keypair, err := NewEphemeralKeypair(nil)
	assert.Nil(t, err)

	bundle := &protobundle.Bundle{MediaType: bundleV03MediaType}
	content := DSSEData{Data: []byte("hello world"), PayloadType: "something"}
	envelopeBody = content.PreAuthEncoding()
	signature, digest, err := keypair.SignData(ctx, content.PreAuthEncoding())
	assert.Nil(t, err)

	content.Bundle(bundle, signature, digest, keypair.GetHashAlgorithm())
	bundle.VerificationMaterial = &protobundle.VerificationMaterial{}

	// Test the happy path
	opts := &RekorOptions{Retries: 1, Client: &mockRekor{}}
	rekor := NewRekor(opts)
	pubkey, err := keypair.GetPublicKeyPem()
	assert.Nil(t, err)

	err = rekor.GetTransparencyLogEntry(ctx, []byte(pubkey), bundle)
	assert.Nil(t, err)
	assert.NotNil(t, bundle.VerificationMaterial.TlogEntries)
}

func Test_GetTransparencyLogEntryRekorV2(t *testing.T) {
	ctx := context.Background()

	// First create a bundle with DSSE content
	keypair, err := NewEphemeralKeypair(nil)
	assert.Nil(t, err)

	bundle := &protobundle.Bundle{MediaType: bundleV03MediaType}
	content := DSSEData{Data: []byte("hello world"), PayloadType: "something"}
	envelopeBody = content.PreAuthEncoding()
	signature, digest, err := keypair.SignData(ctx, content.PreAuthEncoding())
	assert.Nil(t, err)

	content.Bundle(bundle, signature, digest, keypair.GetHashAlgorithm())
	bundle.VerificationMaterial = &protobundle.VerificationMaterial{}

	opts := &RekorOptions{Retries: 1, ClientV2: &mockRekorV2{}, Version: rekorV2}
	rekor := NewRekor(opts)

	pubkey, err := keypair.GetPublicKeyPem()
	assert.Nil(t, err)

	err = rekor.GetTransparencyLogEntry(ctx, []byte(pubkey), bundle)
	assert.Nil(t, err)
	assert.NotNil(t, bundle.VerificationMaterial.TlogEntries)
}

type mockCertificateChainProvider struct {
	chain [][]byte
}

func (m *mockCertificateChainProvider) GetCertificateChain(_ context.Context, _ Keypair, _ *CertificateProviderOptions) ([][]byte, error) {
	return m.chain, nil
}

func Test_GetTransparencyLogEntryRekorV2Verifier(t *testing.T) {
	ctx := context.Background()

	virtualSigstoreOnce.Do(setupVirtualSigstore)
	require.NoError(t, virtualSigstoreErr)

	leafCert, _, err := virtualSigstore.GenerateLeafCert("identity", "issuer")
	require.NoError(t, err)
	fulcioCA, ok := virtualSigstore.FulcioCertificateAuthorities()[0].(*root.FulcioCertificateAuthority)
	require.True(t, ok)
	require.NotEmpty(t, fulcioCA.Intermediates)
	intermediateCert := fulcioCA.Intermediates[0]

	leafCertPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: leafCert.Raw,
	})

	keypair, err := NewEphemeralKeypair(nil)
	require.NoError(t, err)
	pubKeyPEMStr, err := keypair.GetPublicKeyPem()
	require.NoError(t, err)
	pubKeyPEM := []byte(pubKeyPEMStr)
	pubKeyBlock, _ := pem.Decode(pubKeyPEM)
	require.NotNil(t, pubKeyBlock)

	makeBundle := func(t *testing.T, vm *protobundle.VerificationMaterial) *protobundle.Bundle {
		t.Helper()
		b := &protobundle.Bundle{MediaType: bundleV03MediaType}
		content := &PlainData{Data: []byte("hello world")}
		sig, digest, signErr := keypair.SignData(ctx, content.PreAuthEncoding())
		require.NoError(t, signErr)
		content.Bundle(b, sig, digest, keypair.GetHashAlgorithm())
		b.VerificationMaterial = vm
		return b
	}

	tests := []struct {
		name              string
		verifierPEM       []byte
		vm                *protobundle.VerificationMaterial
		expectCertDER     []byte
		expectPubKeyDER   []byte
		expectErrContains string
	}{
		{
			name:        "certificate_chain",
			verifierPEM: leafCertPEM,
			vm: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_X509CertificateChain{
					X509CertificateChain: &protocommon.X509CertificateChain{
						Certificates: []*protocommon.X509Certificate{
							{RawBytes: leafCert.Raw},
						},
					},
				},
			},
			expectCertDER: leafCert.Raw,
		},
		{
			name:        "certificate_chain_with_intermediate",
			verifierPEM: leafCertPEM,
			vm: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_X509CertificateChain{
					X509CertificateChain: &protocommon.X509CertificateChain{
						Certificates: []*protocommon.X509Certificate{
							{RawBytes: leafCert.Raw},
							{RawBytes: intermediateCert.Raw},
						},
					},
				},
			},
			expectCertDER: leafCert.Raw,
		},
		{
			name:        "certificate",
			verifierPEM: leafCertPEM,
			vm: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_Certificate{
					Certificate: &protocommon.X509Certificate{
						RawBytes: leafCert.Raw,
					},
				},
			},
			expectCertDER: leafCert.Raw,
		},
		{
			name:        "public_key",
			verifierPEM: pubKeyPEM,
			vm: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_PublicKey{
					PublicKey: &protocommon.PublicKeyIdentifier{
						Hint: string(keypair.GetHint()),
					},
				},
			},
			expectPubKeyDER: pubKeyBlock.Bytes,
		},
		{
			name:              "invalid_pem",
			verifierPEM:       []byte("not a pem block"),
			vm:                &protobundle.VerificationMaterial{},
			expectErrContains: "failed to decode PEM block",
		},
		{
			name: "unknown_pem_type",
			verifierPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "PRIVATE KEY",
				Bytes: []byte("dummy"),
			}),
			vm:                &protobundle.VerificationMaterial{},
			expectErrContains: "unknown key type: PRIVATE KEY",
		},
		{
			name: "malformed_certificate_der",
			verifierPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: []byte("not der"),
			}),
			vm:                &protobundle.VerificationMaterial{},
			expectErrContains: "x509:",
		},
		{
			name: "malformed_public_key_der",
			verifierPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "PUBLIC KEY",
				Bytes: []byte("not der"),
			}),
			vm:                &protobundle.VerificationMaterial{},
			expectErrContains: "asn1:",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &mockRekorV2{}
			rekor := NewRekor(&RekorOptions{ClientV2: client, Version: rekorV2})
			b := makeBundle(t, tc.vm)

			err := rekor.GetTransparencyLogEntry(ctx, tc.verifierPEM, b)
			if tc.expectErrContains != "" {
				require.ErrorContains(t, err, tc.expectErrContains)
				assert.Nil(t, client.lastEntry)
				return
			}

			require.NoError(t, err)
			require.Len(t, b.GetVerificationMaterial().GetTlogEntries(), 1)
			req, ok := client.lastEntry.(*rekortilespb.HashedRekordRequestV002)
			require.True(t, ok, "expected *rekortilespb.HashedRekordRequestV002, got %T", client.lastEntry)

			verifier := req.GetSignature().GetVerifier()
			require.NotNil(t, verifier)
			assert.Equal(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256, verifier.GetKeyDetails())

			if tc.expectCertDER != nil {
				require.NotNil(t, verifier.GetX509Certificate())
				assert.Equal(t, tc.expectCertDER, verifier.GetX509Certificate().GetRawBytes())
				assert.Nil(t, verifier.GetPublicKey())
			}
			if tc.expectPubKeyDER != nil {
				require.NotNil(t, verifier.GetPublicKey())
				assert.Equal(t, tc.expectPubKeyDER, verifier.GetPublicKey().GetRawBytes())
				assert.Nil(t, verifier.GetX509Certificate())
			}
		})
	}
}

func Test_BundleRekorV2WithCertificateChainProvider(t *testing.T) {
	virtualSigstoreOnce.Do(setupVirtualSigstore)
	require.NoError(t, virtualSigstoreErr)

	leafCert, leafPrivKey, err := virtualSigstore.GenerateLeafCert("identity", "issuer")
	require.NoError(t, err)
	leafSigner, ok := leafPrivKey.(crypto.Signer)
	require.True(t, ok)

	algDetails, err := signature.GetAlgorithmDetails(protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256)
	require.NoError(t, err)
	keypair := &EphemeralKeypair{
		options:    &EphemeralKeypairOptions{Algorithm: protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256},
		privKey:    leafSigner,
		algDetails: algDetails,
	}
	algRegistry, err := signature.NewAlgorithmRegistryConfig([]protocommon.PublicKeyDetails{
		protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
	})
	require.NoError(t, err)

	fulcioCA, ok := virtualSigstore.FulcioCertificateAuthorities()[0].(*root.FulcioCertificateAuthority)
	require.True(t, ok)
	require.NotEmpty(t, fulcioCA.Intermediates)
	intermediateCert := fulcioCA.Intermediates[0]

	chainProvider := &mockCertificateChainProvider{
		chain: [][]byte{leafCert.Raw, intermediateCert.Raw},
	}

	contents := []struct {
		name    string
		content Content
	}{
		{name: "plain_data", content: &PlainData{Data: []byte("hello world")}},
		{name: "dsse_data", content: &DSSEData{Data: []byte("hello world"), PayloadType: "application/vnd.in-toto+json"}},
	}

	for _, tc := range contents {
		t.Run(tc.name, func(t *testing.T) {
			client := &mockRekorV2{}
			b, err := Bundle(tc.content, keypair, BundleOptions{
				CertificateChainProvider: chainProvider,
				TransparencyLogs:         []Transparency{NewRekor(&RekorOptions{ClientV2: client, Version: rekorV2})},
			})
			require.NoError(t, err)
			require.Len(t, b.GetVerificationMaterial().GetX509CertificateChain().GetCertificates(), 2)
			require.Len(t, b.GetVerificationMaterial().GetTlogEntries(), 1)

			req, ok := client.lastEntry.(*rekortilespb.HashedRekordRequestV002)
			require.True(t, ok, "expected *rekortilespb.HashedRekordRequestV002, got %T", client.lastEntry)

			verifier := req.GetSignature().GetVerifier()
			require.NotNil(t, verifier.GetX509Certificate())
			assert.Equal(t, leafCert.Raw, verifier.GetX509Certificate().GetRawBytes())
			assert.Equal(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256, verifier.GetKeyDetails())
			assert.Nil(t, verifier.GetPublicKey())

			entry, err := rekortileshashedrekord.ToLogEntry(req, algRegistry)
			require.NoError(t, err)
			require.NotNil(t, entry)
		})
	}
}

type mockRekorConflict struct {
	mockRekor
}

func (m *mockRekorConflict) CreateLogEntryContext(_ context.Context, _ *entries.CreateLogEntryParams, _ ...entries.ClientOption) (*entries.CreateLogEntryCreated, error) {
	return nil, &entries.CreateLogEntryConflict{
		Location: strfmt.URI("http://rekor.example.com/api/v1/log/entries/abcdef1234567890"),
	}
}

func (m *mockRekorConflict) GetLogEntryByUUIDContext(ctx context.Context, params *entries.GetLogEntryByUUIDParams, _ ...entries.ClientOption) (*entries.GetLogEntryByUUIDOK, error) {
	if params.EntryUUID != "abcdef1234567890" {
		return nil, fmt.Errorf("unexpected uuid: %s", params.EntryUUID)
	}

	created, err := m.mockRekor.CreateLogEntryContext(ctx, nil)
	if err != nil {
		return nil, err
	}

	return &entries.GetLogEntryByUUIDOK{
		Payload: created.Payload,
	}, nil
}

func Test_GetTransparencyLogEntryConflictV1(t *testing.T) {
	ctx := context.Background()

	keypair, err := NewEphemeralKeypair(nil)
	assert.Nil(t, err)

	bundle := &protobundle.Bundle{MediaType: bundleV03MediaType}
	content := DSSEData{Data: []byte("hello world"), PayloadType: "something"}
	envelopeBody = content.PreAuthEncoding()
	signature, digest, err := keypair.SignData(ctx, content.PreAuthEncoding())
	assert.Nil(t, err)

	content.Bundle(bundle, signature, digest, keypair.GetHashAlgorithm())
	bundle.VerificationMaterial = &protobundle.VerificationMaterial{}

	opts := &RekorOptions{Retries: 1, Client: &mockRekorConflict{}}
	rekor := NewRekor(opts)

	pubkey, err := keypair.GetPublicKeyPem()
	assert.Nil(t, err)

	err = rekor.GetTransparencyLogEntry(ctx, []byte(pubkey), bundle)
	assert.Nil(t, err)
	assert.NotNil(t, bundle.VerificationMaterial.TlogEntries)
}
