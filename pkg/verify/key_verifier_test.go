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

package verify_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/internal/limits"
	"github.com/sigstore/sigstore-go/internal/pqc"
	"github.com/sigstore/sigstore-go/internal/pqctest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inTotoPayloadType = "application/vnd.in-toto+json"

var (
	mldsaParams  = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	testArtifact = []byte("hello world")
	withArtifact = verify.WithArtifactDigest("sha256", sha256Sum(testArtifact))
)

func sha256Sum(data []byte) []byte {
	digest := sha256.Sum256(data)
	return digest[:]
}

func generateMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

// signV2 returns a signature over data for a key or PKI bundle.
func signV2(t *testing.T, key crypto.Signer, data []byte) []byte {
	t.Helper()
	sig, err := key.Sign(rand.Reader, pqc.SignedMessage(sha256.Sum256(data)), crypto.Hash(0))
	require.NoError(t, err)
	return sig
}

// statementPayload returns an in-toto statement for the artifact and its DSSE
// pre-authentication encoding.
func statementPayload(artifact []byte) (*bundleV2.Payload, []byte) {
	statement := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"artifact","digest":{"sha256":"%s"}}],"predicateType":"https://example.com/predicate","predicate":{}}`, hex.EncodeToString(sha256Sum(artifact)))
	return &bundleV2.Payload{Payload: statement, PayloadType: inTotoPayloadType}, dsse.PAE(inTotoPayloadType, statement)
}

func timestampData(timestamps [][]byte) *bundleV2.TimestampVerificationData {
	if len(timestamps) == 0 {
		return nil
	}
	data := &bundleV2.TimestampVerificationData{}
	for _, ts := range timestamps {
		data.Rfc3161Timestamps = append(data.Rfc3161Timestamps, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts})
	}
	return data
}

// newBundleV2 creates a bundle and round-trips it through JSON.
func newBundleV2(t *testing.T, payload *bundleV2.Payload, material *bundleV2.VerificationMaterial) *bundle.BundleV2 {
	t.Helper()
	b, err := bundle.NewBundleV2(&bundleV2.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle.v2.0+json",
		VerificationMaterial: material,
		Payload:              payload,
	})
	require.NoError(t, err)
	bundleJSON, err := b.MarshalJSON()
	require.NoError(t, err)
	var read bundle.BundleV2
	require.NoError(t, read.UnmarshalJSON(bundleJSON))
	return &read
}

func newKeyBundle(t *testing.T, payload *bundleV2.Payload, sig []byte, timestamps ...[]byte) *bundle.BundleV2 {
	t.Helper()
	return newBundleV2(t, payload, &bundleV2.VerificationMaterial{
		Content: &bundleV2.VerificationMaterial_PublicKey{
			PublicKey: &bundleV2.PublicKey{
				Signature:  &bundleV2.Signature{Signature: sig},
				Timestamps: timestampData(timestamps),
			},
		},
	})
}

func newLogProofBundle(t *testing.T) *bundle.BundleV2 {
	t.Helper()
	return newBundleV2(t, nil, &bundleV2.VerificationMaterial{
		Content: &bundleV2.VerificationMaterial_TransparencyLogProof{
			TransparencyLogProof: &bundleV2.TransparencyLogProof{Proof: []byte("proof")},
		},
	})
}

func expiringKey(t *testing.T, pub crypto.PublicKey, start, end time.Time) root.TimeConstrainedVerifier {
	t.Helper()
	verifier, err := signature.LoadDefaultVerifier(pub)
	require.NoError(t, err)
	return root.NewExpiringKey(verifier, start, end)
}

type tsaMaterial struct {
	root.BaseTrustedMaterial
	authorities []root.TimestampingAuthority
}

func (m *tsaMaterial) TimestampingAuthorities() []root.TimestampingAuthority { return m.authorities }

func trustedTSAs(authorities ...root.TimestampingAuthority) root.TrustedMaterial {
	return &tsaMaterial{authorities: authorities}
}

func TestKeyVerifier_Verify(t *testing.T) {
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")

	for _, params := range mldsaParams {
		t.Run(params.String(), func(t *testing.T) {
			key := generateMLDSAKey(t, params)
			trusted := root.TrustedMaterialCollection{
				trustedTSAs(&tsa.SigstoreTimestampingAuthority),
				root.NewTrustedPublicKeyVerifiers(expiringKey(t, key.Public(), time.Time{}, time.Time{})),
			}
			verifier, err := verify.NewKeyVerifier(trusted, verify.WithKeySignedTimestamps(1))
			require.NoError(t, err)

			sig := signV2(t, key, testArtifact)
			ts := tsa.Timestamp(t, sig, time.Now())
			b := newKeyBundle(t, nil, sig, ts)

			for _, artifactPolicy := range []verify.ArtifactPolicyOption{
				verify.WithArtifact(bytes.NewReader(testArtifact)),
				withArtifact,
			} {
				result, err := verifier.Verify(b, verify.NewPolicy(artifactPolicy, verify.WithKey()))
				require.NoError(t, err)
				assert.True(t, result.Verified)
				assert.Len(t, result.Timestamps, 1)
				assert.Nil(t, result.Statement)
				assert.Nil(t, result.VerifiedIdentity)
				assert.Nil(t, result.Certificate)
			}

			payload, pae := statementPayload(testArtifact)
			sig = signV2(t, key, pae)
			ts = tsa.Timestamp(t, sig, time.Now())
			b = newKeyBundle(t, payload, sig, ts)
			for _, artifactPolicy := range []verify.ArtifactPolicyOption{withArtifact, verify.WithoutArtifactUnsafe()} {
				result, err := verifier.Verify(b, verify.NewPolicy(artifactPolicy, verify.WithKey()))
				require.NoError(t, err)
				assert.Equal(t, "https://example.com/predicate", result.Statement.GetPredicateType())
			}
		})
	}
}

func TestKeyVerifier_Verify_Rejects(t *testing.T) {
	key := generateMLDSAKey(t, mldsa.MLDSA65())
	sig := signV2(t, key, testArtifact)
	payload, pae := statementPayload(testArtifact)
	payloadSig := signV2(t, key, pae)
	changedPayload, _ := statementPayload([]byte("changed"))
	changedPayloadType := &bundleV2.Payload{Payload: payload.Payload, PayloadType: "application/json"}
	otherPayload, otherPAE := statementPayload([]byte("other"))

	changedSig := slices.Clone(sig)
	changedSig[0] ^= 0xff
	loggedSig, err := key.Sign(rand.Reader, append([]byte("c2sp.org/idleaf-tlog\x00"), sha256Sum(sha256Sum(testArtifact))...), nil)
	require.NoError(t, err)

	certID, err := verify.NewShortCertificateIdentity("https://issuer.example.com", "", "foo@example.com", "")
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		bundle *bundle.BundleV2
		policy verify.PolicyBuilder
		want   string
	}{
		{"changed artifact", newKeyBundle(t, nil, sig), verify.NewPolicy(verify.WithArtifact(bytes.NewReader([]byte("changed"))), verify.WithKey()), "no matching trusted public key"},
		{"changed digest", newKeyBundle(t, nil, sig), verify.NewPolicy(verify.WithArtifactDigest("sha256", sha256Sum([]byte("changed"))), verify.WithKey()), "no matching trusted public key"},
		{"changed signature", newKeyBundle(t, nil, changedSig), verify.NewPolicy(withArtifact, verify.WithKey()), "no matching trusted public key"},
		{"changed payload", newKeyBundle(t, changedPayload, payloadSig), verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithKey()), "no matching trusted public key"},
		{"changed payload type", newKeyBundle(t, changedPayloadType, payloadSig), verify.NewPolicy(withArtifact, verify.WithKey()), "no matching trusted public key"},
		{"statement about another artifact", newKeyBundle(t, otherPayload, signV2(t, key, otherPAE)), verify.NewPolicy(withArtifact, verify.WithKey()), "digest"},
		{"signature for the transparency log flow", newKeyBundle(t, nil, loggedSig), verify.NewPolicy(withArtifact, verify.WithKey()), "no matching trusted public key"},
		{"transparency log proof bundle", newLogProofBundle(t), verify.NewPolicy(withArtifact, verify.WithKey()), "not signed with a managed key"},
		{"no artifact", newKeyBundle(t, nil, sig), verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithKey()), "artifact digest must be provided"},
		{"identity policy", newKeyBundle(t, nil, sig), verify.NewPolicy(withArtifact, verify.WithCertificateIdentity(certID)), "entity was signed with a public key"},
		{"context policy", newKeyBundle(t, nil, sig), verify.NewPolicy(withArtifact, verify.WithKey(), verify.WithContext(sha256Sum(nil))), "WithContext is only supported by IdentityVerifier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trusted := root.NewTrustedPublicKeyVerifiers(expiringKey(t, key.Public(), time.Time{}, time.Time{}))
			verifier, err := verify.NewKeyVerifier(trusted, verify.WithKeyNoObserverTimestamps())
			require.NoError(t, err)
			_, err = verifier.Verify(tc.bundle, tc.policy)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestKeyVerifier_Verify_TrustedKeys(t *testing.T) {
	key := generateMLDSAKey(t, mldsa.MLDSA65())
	classicalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	b := newKeyBundle(t, nil, signV2(t, key, testArtifact))
	policy := verify.NewPolicy(withArtifact, verify.WithKey())

	forever := func(pub crypto.PublicKey) root.TimeConstrainedVerifier {
		return expiringKey(t, pub, time.Time{}, time.Time{})
	}
	other := forever(generateMLDSAKey(t, mldsa.MLDSA65()).Public())
	otherSize := forever(generateMLDSAKey(t, mldsa.MLDSA44()).Public())
	expired := expiringKey(t, key.Public(), time.Time{}, time.Now().Add(-time.Hour))

	for _, tc := range []struct {
		name string
		keys []root.TimeConstrainedVerifier
		want string
	}{
		{"several keys", []root.TimeConstrainedVerifier{nil, forever(classicalKey.Public()), otherSize, other, forever(key.Public())}, ""},
		{"one key with two validity periods", []root.TimeConstrainedVerifier{expired, forever(key.Public())}, ""},
		{"other keys", []root.TimeConstrainedVerifier{otherSize, other}, "no matching trusted public key"},
		{"classical key", []root.TimeConstrainedVerifier{forever(classicalKey.Public())}, "no trusted ML-DSA public keys found"},
		{"no keys", nil, "no trusted ML-DSA public keys found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, err := verify.NewKeyVerifier(root.NewTrustedPublicKeyVerifiers(tc.keys...), verify.WithKeyCurrentTime())
			require.NoError(t, err)
			result, err := verifier.Verify(b, policy)
			if tc.want != "" {
				assert.ErrorContains(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			assert.True(t, result.Verified)
			assert.Empty(t, result.Timestamps)
			assert.True(t, key.PublicKey().Equal(result.PublicKey))
		})
	}

	t.Run("classical signature", func(t *testing.T) {
		digest := sha256Sum(pqc.SignedMessage(sha256.Sum256(testArtifact)))
		sig, err := classicalKey.Sign(rand.Reader, digest, crypto.SHA256)
		require.NoError(t, err)
		verifier, err := verify.NewKeyVerifier(root.NewTrustedPublicKeyVerifiers(forever(classicalKey.Public())), verify.WithKeyCurrentTime())
		require.NoError(t, err)
		_, err = verifier.Verify(newKeyBundle(t, nil, sig), policy)
		assert.ErrorContains(t, err, "no trusted ML-DSA public keys found")
	})
}

func TestKeyVerifier_Verify_ValidityPeriod(t *testing.T) {
	tsaA := pqctest.NewTSA(t, "https://a.example.com")
	tsaB := pqctest.NewTSA(t, "https://b.example.com")
	key := generateMLDSAKey(t, mldsa.MLDSA44())
	sig := signV2(t, key, testArtifact)

	// The key was retired between the two timestamps
	now := time.Now()
	retired := expiringKey(t, key.Public(), time.Time{}, now.Add(-20*time.Second))
	current := expiringKey(t, key.Public(), now.Add(-time.Hour), now.Add(time.Hour))
	before := tsaA.Timestamp(t, sig, now.Add(-40*time.Second))
	after := tsaB.Timestamp(t, sig, now)

	signedTimestamps := verify.WithKeySignedTimestamps(1)
	currentTime := verify.WithKeyCurrentTime()
	noTimestamps := verify.WithKeyNoObserverTimestamps()

	for _, tc := range []struct {
		name       string
		key        root.TimeConstrainedVerifier
		timestamps [][]byte
		options    []verify.KeyVerifierOption
		wantTimes  int
		wantErr    string
	}{
		{"retired key, timestamp from before", retired, [][]byte{before}, []verify.KeyVerifierOption{signedTimestamps}, 1, ""},
		{"retired key, timestamp from after", retired, [][]byte{after}, []verify.KeyVerifierOption{signedTimestamps}, 0, "outside of the key's validity period"},
		{"retired key, one of two timestamps from after", retired, [][]byte{before, after}, []verify.KeyVerifierOption{signedTimestamps}, 0, "outside of the key's validity period"},
		{"retired key, current time", retired, [][]byte{before}, []verify.KeyVerifierOption{currentTime}, 0, "use WithKeySignedTimestamps"},
		{"retired key, current time without timestamps", retired, nil, []verify.KeyVerifierOption{currentTime}, 0, "outside of the key's validity period"},
		{"retired key, timestamp and current time", retired, [][]byte{before}, []verify.KeyVerifierOption{signedTimestamps, currentTime}, 0, "outside of the key's validity period"},
		{"retired key, time not checked", retired, [][]byte{before}, []verify.KeyVerifierOption{noTimestamps}, 0, ""},
		{"current key, current time", current, [][]byte{before}, []verify.KeyVerifierOption{currentTime}, 0, ""},
		{"current key, timestamp and current time", current, [][]byte{before}, []verify.KeyVerifierOption{signedTimestamps, currentTime}, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trusted := root.TrustedMaterialCollection{
				trustedTSAs(&tsaA.SigstoreTimestampingAuthority, &tsaB.SigstoreTimestampingAuthority),
				root.NewTrustedPublicKeyVerifiers(tc.key),
			}
			verifier, err := verify.NewKeyVerifier(trusted, tc.options...)
			require.NoError(t, err)
			result, err := verifier.Verify(newKeyBundle(t, nil, sig, tc.timestamps...), verify.NewPolicy(withArtifact, verify.WithKey()))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, result.Timestamps, tc.wantTimes)
		})
	}
}

// timestampCase is a test case for verifying signed timestamps.
type timestampCase struct {
	name        string
	threshold   int
	timestamps  [][]byte
	authorities []root.TimestampingAuthority
	wantErr     string
}

// timestampCases returns test cases for any verifier that checks signed
// timestamps.
func timestampCases(t *testing.T, sig []byte) []timestampCase {
	t.Helper()
	now := time.Now()
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	untrusted := pqctest.NewTSA(t, "https://untrusted.example.com")
	trusted := []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority}

	// ECDSA leaf issued by the ML-DSA intermediate
	classicalLeaf, classicalLeafKey, err := testutils.GenerateLeafCert(tsa.Intermediates[0], tsa.IntermediateKey)
	require.NoError(t, err)
	withClassicalLeaf := tsa.SigstoreTimestampingAuthority
	withClassicalLeaf.Leaf = classicalLeaf
	withoutLeaf := tsa.SigstoreTimestampingAuthority
	withoutLeaf.Leaf = nil
	withClassicalIntermediate := tsa.SigstoreTimestampingAuthority
	classicalIntermediate, _, err := testutils.GenerateSubordinateCa(tsa.Root, tsa.RootKey)
	require.NoError(t, err)
	withClassicalIntermediate.Intermediates = []*x509.Certificate{tsa.Intermediates[0], classicalIntermediate}
	withClassicalRoot := tsa.SigstoreTimestampingAuthority
	withClassicalRoot.Root, _, err = testutils.GenerateRootCa()
	require.NoError(t, err)

	// Check that this timestamp verifies on its own, so that the cases below test
	// the ML-DSA check
	classical := classicalTimestamp(t, sig, now, classicalLeafKey, classicalLeaf)
	_, err = withoutLeaf.Verify(classical, sig)
	require.NoError(t, err)

	return []timestampCase{
		{"one timestamp", 1, [][]byte{tsa.Timestamp(t, sig, now)}, trusted, ""},
		{"classical authority also trusted", 1, [][]byte{tsa.Timestamp(t, sig, now)}, []root.TimestampingAuthority{&withClassicalLeaf, &tsa.SigstoreTimestampingAuthority}, ""},
		{"timestamp over other data", 1, [][]byte{tsa.Timestamp(t, []byte("other"), now)}, trusted, "threshold not met"},
		{"untrusted authority", 1, [][]byte{untrusted.Timestamp(t, sig, now)}, trusted, "threshold not met"},
		{"two timestamps from one authority", 2, [][]byte{tsa.Timestamp(t, sig, now), tsa.Timestamp(t, sig, now)}, trusted, "threshold not met"},
		{"too many timestamps", 1, slices.Repeat([][]byte{tsa.Timestamp(t, sig, now)}, limits.MaxAllowedTimestamps+1), trusted, "too many signed timestamps"},
		{"no trusted authorities", 1, [][]byte{tsa.Timestamp(t, sig, now)}, nil, "no usable timestamping authorities"},
		{"classical leaf", 1, [][]byte{classical}, []root.TimestampingAuthority{&withClassicalLeaf}, "no usable timestamping authorities"},
		{"classical leaf only in the timestamp", 1, [][]byte{classical}, []root.TimestampingAuthority{&withoutLeaf}, "no usable timestamping authorities"},
		{"classical intermediate", 1, [][]byte{tsa.Timestamp(t, sig, now)}, []root.TimestampingAuthority{&withClassicalIntermediate}, "no usable timestamping authorities"},
		{"classical root", 1, [][]byte{tsa.Timestamp(t, sig, now)}, []root.TimestampingAuthority{&withClassicalRoot}, "no usable timestamping authorities"},
	}
}

// classicalTimestamp returns a timestamp signed with an ECDSA key. It uses a
// made-up policy OID because the timestamp-authority library checks that its own
// OIDs match the key type.
func classicalTimestamp(t *testing.T, sig []byte, at time.Time, leafKey crypto.Signer, leaf *x509.Certificate) []byte {
	t.Helper()
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm:     crypto.SHA256,
		HashedMessage:     sha256Sum(sig),
		Time:              at,
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4},
		AddTSACertificate: true,
	}).CreateResponseWithOpts(leaf, leafKey, crypto.SHA256)
	require.NoError(t, err)
	return resp
}

func TestKeyVerifier_Verify_Timestamps(t *testing.T) {
	key := generateMLDSAKey(t, mldsa.MLDSA44())
	sig := signV2(t, key, testArtifact)
	keys := root.NewTrustedPublicKeyVerifiers(expiringKey(t, key.Public(), time.Time{}, time.Time{}))

	cases := append(timestampCases(t, sig), timestampCase{"no timestamps", 1, nil, []root.TimestampingAuthority{&pqctest.NewTSA(t, "").SigstoreTimestampingAuthority}, "threshold not met"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trusted := root.TrustedMaterialCollection{trustedTSAs(tc.authorities...), keys}
			b := newKeyBundle(t, nil, sig, tc.timestamps...)
			policy := verify.NewPolicy(withArtifact, verify.WithKey())

			verifier, err := verify.NewKeyVerifier(trusted, verify.WithKeySignedTimestamps(tc.threshold))
			require.NoError(t, err)
			result, err := verifier.Verify(b, policy)
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Len(t, result.Timestamps, tc.threshold)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}

			verifier, err = verify.NewKeyVerifier(trusted, verify.WithKeyNoObserverTimestamps())
			require.NoError(t, err)
			result, err = verifier.Verify(b, policy)
			require.NoError(t, err)
			assert.Empty(t, result.Timestamps)
		})
	}
}
