// Copyright 2023 The Sigstore Authors.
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
	"crypto/rand"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	rekorv1 "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TODO(issue#53): Add unit tests for online log verification and inclusion proofs
func TestTlogVerifier(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	var ts []root.Timestamp
	ts, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.NoError(t, err)
	// 1 verified timestamp
	assert.Len(t, ts, 1)

	ts, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, false)
	assert.NoError(t, err)
	// 0 verified timestamps, since integrated timestamps are ignored
	assert.Len(t, ts, 0)

	virtualSigstore2, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(entity, virtualSigstore2, 1, true)
	assert.Error(t, err) // different sigstore instance should fail to verify

	// Attempt to use tlog with integrated time outside certificate validity.
	//
	// This time was chosen assuming the Fulcio signing certificate expires
	// after 5 minutes, but while the TSA intermediate is still valid (2 hours).
	entity, err = virtualSigstore.AttestAtTime("foo@example.com", "issuer", statement, time.Now().Add(30*time.Minute), false)
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.Error(t, err)
}

type oneTrustedOneUntrustedLogEntry struct {
	*ca.TestEntity
	UntrustedTestEntity *ca.TestEntity
}

func (e *oneTrustedOneUntrustedLogEntry) TlogEntries() ([]*tlog.Entry, error) {
	entries, err := e.TestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}

	otherEntries, err := e.UntrustedTestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}

	return append(entries, otherEntries...), nil
}

func TestIgnoredTLogEntries(t *testing.T) {
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)

	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	untrustedSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)
	untrustedEntity, err := untrustedSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	// success: entry that cannot be verified is ignored
	_, err = verify.VerifyTlogEntry(&oneTrustedOneUntrustedLogEntry{entity, untrustedEntity}, virtualSigstore, 1, true)
	assert.NoError(t, err)

	// failure: threshold of 2 is not met since 1 untrusted entry is ignored
	_, err = verify.VerifyTlogEntry(&oneTrustedOneUntrustedLogEntry{entity, untrustedEntity}, virtualSigstore, 2, true)
	assert.Error(t, err)
}

// invalidTLogEntity constructs a bundle with a Rekor response, but without an inclusion proof or promise
type invalidTLogEntity struct {
	*ca.TestEntity
}

func (e *invalidTLogEntity) TlogEntries() ([]*tlog.Entry, error) {
	entries, err := e.TestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}
	var invalidEntries []*tlog.Entry
	for _, entry := range entries {
		body, err := base64.StdEncoding.DecodeString(entry.Body().(string))
		if err != nil {
			return nil, err
		}
		invalidEntry, err := tlog.NewEntry(body, entry.IntegratedTime().Unix(), entry.LogIndex(), []byte(entry.LogKeyID()), nil, nil) //nolint:staticcheck
		if err != nil {
			return nil, err
		}
		invalidEntries = append(invalidEntries, invalidEntry)
	}
	return invalidEntries, nil
}

func TestInvalidTLogEntries(t *testing.T) {
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)

	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	// failure: threshold of 1 is not met with invalid entry
	_, err = verify.VerifyTlogEntry(&invalidTLogEntity{entity}, virtualSigstore, 1, true)
	assert.Error(t, err)
	if err.Error() != "entry must contain an inclusion proof and/or promise" {
		t.Errorf("expected error with missing proof/promises, got: %v", err.Error())
	}
}

type noTLogEntity struct {
	*ca.TestEntity
}

func (e *noTLogEntity) TlogEntries() ([]*tlog.Entry, error) {
	return []*tlog.Entry{}, nil
}

func TestNoTLogEntries(t *testing.T) {
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)

	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	// failure: threshold of 1 is not met with no entries
	_, err = verify.VerifyTlogEntry(&noTLogEntity{entity}, virtualSigstore, 1, true)
	assert.Error(t, err)
	if !strings.Contains(err.Error(), "not enough verified log entries from transparency log") {
		t.Errorf("expected error with timestamp threshold, got: %v", err.Error())
	}
}

type dupTlogEntity struct {
	*ca.TestEntity
}

func (e *dupTlogEntity) TlogEntries() ([]*tlog.Entry, error) {
	entries, err := e.TestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}

	return append(entries, entries[0]), nil
}

func TestDuplicateTlogEntries(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(&dupTlogEntity{entity}, virtualSigstore, 1, true)
	assert.ErrorContains(t, err, "duplicate tlog entries found") // duplicate tlog entries should fail to verify
}

type sameLogIDDifferentIndexEntity struct {
	*ca.TestEntity
	VirtualSigstore *ca.VirtualSigstore
}

func (e *sameLogIDDifferentIndexEntity) TlogEntries() ([]*tlog.Entry, error) {
	entries, err := e.TestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}
	entry1 := entries[0]
	body, err := base64.StdEncoding.DecodeString(entry1.Body().(string))
	if err != nil {
		return nil, err
	}

	rekorLogID, err := e.VirtualSigstore.RekorLogID()
	if err != nil {
		return nil, err
	}
	rekorLogIDRaw, err := hex.DecodeString(rekorLogID)
	if err != nil {
		return nil, err
	}

	b2 := tlog.RekorPayload{
		LogID:          rekorLogID,
		IntegratedTime: entry1.IntegratedTime().Unix(),
		LogIndex:       entry1.LogIndex() + 1,
		Body:           entry1.Body().(string),
	}
	set2, err := e.VirtualSigstore.RekorSignPayload(b2)
	if err != nil {
		return nil, err
	}

	entry2, err := tlog.NewEntry(body, entry1.IntegratedTime().Unix(), entry1.LogIndex()+1, rekorLogIDRaw, set2, nil) //nolint:staticcheck
	if err != nil {
		return nil, err
	}
	return []*tlog.Entry{entry1, entry2}, nil
}

func TestSameLogIDDifferentIndexTlogEntries(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	wrappedEntity := &sameLogIDDifferentIndexEntity{
		TestEntity:      entity,
		VirtualSigstore: virtualSigstore,
	}

	// Threshold of 1 should succeed with 2 entries from the same log
	ts, err := verify.VerifyTlogEntry(wrappedEntity, virtualSigstore, 1, true)
	assert.NoError(t, err)
	// It must return exactly 1 observer timestamp (deduplicated)
	assert.Len(t, ts, 1)

	// Threshold of 2 should fail because both entries are from the same log (only 1 witness)
	_, err = verify.VerifyTlogEntry(wrappedEntity, virtualSigstore, 2, true)
	assert.ErrorContains(t, err, "not enough verified log entries from transparency log")
}

type tooManyTlogEntriesEntity struct {
	*ca.TestEntity
}

func (e *tooManyTlogEntriesEntity) TlogEntries() ([]*tlog.Entry, error) {
	entries, err := e.TestEntity.TlogEntries()
	if err != nil {
		return nil, err
	}
	for range 32 {
		entries = append(entries, entries[0])
	}

	return entries, nil
}

func TestMaxAllowedTlogEntries(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(&tooManyTlogEntriesEntity{entity}, virtualSigstore, 1, true)
	assert.ErrorContains(t, err, "too many tlog entries") // too many tlog entries should fail to verify
}

func TestOfflineInclusionProofVerification(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	integratedTime := time.Now().Add(5 * time.Minute)
	entity, err := virtualSigstore.AttestAtTime("foo@example.com", "issuer", statement, integratedTime, true)
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.NoError(t, err)
}

func TestInclusionProofAuditPath(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstoreWithExistingRekorEntry()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	integratedTime := time.Now().Add(5 * time.Minute)
	entity, err := virtualSigstore.AttestAtTime("foo@example.com", "issuer", statement, integratedTime, true)
	assert.NoError(t, err)

	_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.NoError(t, err)
}

func TestTlogEntryDigestMismatch(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	artifact := []byte("hello world")
	entity, err := virtualSigstore.Sign("foo@example.com", "issuer", artifact)
	assert.NoError(t, err)

	// Verify should succeed normally
	_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.NoError(t, err)

	// Now create an entity with mismatching digest
	fakeDigest := strings.Repeat("a", 32) // 32 bytes for sha256
	mismatchEntity := &mismatchDigestEntity{TestEntity: entity, fakeDigest: []byte(fakeDigest)}
	_, err = verify.VerifyTlogEntry(mismatchEntity, virtualSigstore, 1, true)
	assert.ErrorContains(t, err, "does not match artifact")
}

type mismatchDigestEntity struct {
	*ca.TestEntity
	fakeDigest []byte
}

func (e *mismatchDigestEntity) SignatureContent() (verify.SignatureContent, error) {
	sigContent, err := e.TestEntity.SignatureContent()
	if err != nil {
		return nil, err
	}
	return &mismatchSignatureContent{sigContent, e.fakeDigest}, nil
}

type mismatchSignatureContent struct {
	verify.SignatureContent
	fakeDigest []byte
}

func (c *mismatchSignatureContent) MessageSignatureContent() verify.MessageSignatureContent {
	msgSig := c.SignatureContent.MessageSignatureContent()
	if msgSig == nil {
		return nil
	}
	return &mismatchMessageSignatureContent{msgSig, c.fakeDigest}
}

type mismatchMessageSignatureContent struct {
	verify.MessageSignatureContent
	fakeDigest []byte
}

func (c *mismatchMessageSignatureContent) Digest() []byte {
	return c.fakeDigest
}

func TestTlogEntryDssePayloadHashMismatch(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	assert.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[],"predicate":{}}`)
	entity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	assert.NoError(t, err)

	// Verify should succeed normally
	_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
	assert.NoError(t, err)

	// Now create an entity with mismatching envelope payload
	mismatchEntity := &mismatchEnvelopeEntity{TestEntity: entity}
	_, err = verify.VerifyTlogEntry(mismatchEntity, virtualSigstore, 1, true)
	assert.ErrorContains(t, err, "does not match envelope payload hash")
}

type mismatchEnvelopeEntity struct {
	*ca.TestEntity
}

func (e *mismatchEnvelopeEntity) SignatureContent() (verify.SignatureContent, error) {
	sigContent, err := e.TestEntity.SignatureContent()
	if err != nil {
		return nil, err
	}
	return &mismatchEnvelopeSignatureContent{sigContent}, nil
}

type mismatchEnvelopeSignatureContent struct {
	verify.SignatureContent
}

func (c *mismatchEnvelopeSignatureContent) EnvelopeContent() verify.EnvelopeContent {
	envContent := c.SignatureContent.EnvelopeContent()
	if envContent == nil {
		return nil
	}
	return &mismatchEnvelopeContentWrapper{envContent}
}

type mismatchEnvelopeContentWrapper struct {
	verify.EnvelopeContent
}

func (c *mismatchEnvelopeContentWrapper) RawEnvelope() *dsse.Envelope {
	env := c.EnvelopeContent.RawEnvelope()
	if env == nil {
		return nil
	}
	clone := &dsse.Envelope{
		Payload:     base64.StdEncoding.EncodeToString([]byte("fake payload")),
		PayloadType: env.PayloadType,
		Signatures:  env.Signatures,
	}
	return clone
}

// TestTlogVerifierDSSEHashedRekordV2 verifies a DSSE envelope encoded as a Rekor v2 hashedrekord.
func TestTlogVerifierDSSEHashedRekordV2(t *testing.T) {
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)

	for _, tc := range []struct {
		name string
		alg  v1.PublicKeyDetails
	}{
		{"sha256", v1.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256},
		{"sha384", v1.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384},
		{"sha512", v1.PublicKeyDetails_PKIX_ECDSA_P521_SHA_512},
		{"ed25519ph", v1.PublicKeyDetails_PKIX_ED25519_PH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			virtualSigstore, err := ca.NewVirtualSigstoreWithSigningAlg(tc.alg)
			assert.NoError(t, err)

			entity, err := virtualSigstore.AttestHashedRekordV2("foo@example.com", "issuer", statement)
			assert.NoError(t, err)

			_, err = verify.VerifyTlogEntry(entity, virtualSigstore, 1, true)
			assert.NoError(t, err)

			// Tampering with the envelope changes the reconstructed leaf hash, failing inclusion proof.
			mismatch := &mismatchEnvelopeEntity{TestEntity: entity}
			_, err = verify.VerifyTlogEntry(mismatch, virtualSigstore, 1, true)
			assert.ErrorContains(t, err, "verifying inclusion")
		})
	}
}

type customRekorV1TlogEntity struct {
	*ca.TestEntity
	entry *tlog.Entry
}

func (e *customRekorV1TlogEntity) TlogEntries() ([]*tlog.Entry, error) {
	return []*tlog.Entry{e.entry}, nil
}

func TestTrustedRootTwoKeysSameRekorV1Log(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	statement := []byte(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"customFoo","subject":[{"name":"subject","digest":{"sha256":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}],"predicate":{}}`)
	baseEntity, err := virtualSigstore.Attest("foo@example.com", "issuer", statement)
	require.NoError(t, err)

	baseEntries, err := baseEntity.TlogEntries()
	require.NoError(t, err)
	require.Len(t, baseEntries, 1)
	baseEntry := baseEntries[0]
	bodyBytes, err := base64.StdEncoding.DecodeString(baseEntry.Body().(string))
	require.NoError(t, err)

	integratedTime := baseEntry.IntegratedTime()
	validStart := integratedTime.Add(-time.Hour)
	validEnd := integratedTime.Add(time.Hour)

	type logKey struct {
		name       string
		curve      elliptic.Curve
		hashFunc   crypto.Hash
		keyDetails v1.PublicKeyDetails
		privKey    *ecdsa.PrivateKey
		logID      []byte
		tlogPB     *prototrustroot.TransparencyLogInstance
	}

	keys := []*logKey{
		{
			name:       "ECDSA_P256_SHA_256",
			curve:      elliptic.P256(),
			hashFunc:   crypto.SHA256,
			keyDetails: v1.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
		},
		{
			name:       "ECDSA_P384_SHA_384",
			curve:      elliptic.P384(),
			hashFunc:   crypto.SHA384,
			keyDetails: v1.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384,
		},
	}

	var tlogInstances []*prototrustroot.TransparencyLogInstance
	for _, k := range keys {
		privKey, err := ecdsa.GenerateKey(k.curve, rand.Reader)
		require.NoError(t, err)
		pubBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
		require.NoError(t, err)
		logIDHash := sha256.Sum256(pubBytes)

		k.privKey = privKey
		k.logID = logIDHash[:]
		k.tlogPB = &prototrustroot.TransparencyLogInstance{
			BaseUrl:       "https://rekor.example.com",
			HashAlgorithm: v1.HashAlgorithm_SHA2_256,
			PublicKey: &v1.PublicKey{
				RawBytes:   pubBytes,
				KeyDetails: k.keyDetails,
				ValidFor: &v1.TimeRange{
					Start: timestamppb.New(validStart),
					End:   timestamppb.New(validEnd),
				},
			},
			LogId: &v1.LogId{
				KeyId: k.logID,
			},
		}
		tlogInstances = append(tlogInstances, k.tlogPB)
	}

	trustedRoot, err := root.NewTrustedRootFromProtobuf(&prototrustroot.TrustedRoot{
		MediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		Tlogs:     tlogInstances,
	})
	require.NoError(t, err)

	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			payload := tlog.RekorPayload{
				Body:           baseEntry.Body(),
				IntegratedTime: integratedTime.Unix(),
				LogIndex:       baseEntry.LogIndex(),
				LogID:          hex.EncodeToString(k.logID),
			}
			contents, err := json.Marshal(payload)
			require.NoError(t, err)
			canonicalized, err := jsoncanonicalizer.Transform(contents)
			require.NoError(t, err)

			h := k.hashFunc.New()
			_, err = h.Write(canonicalized)
			require.NoError(t, err)
			setSig, err := ecdsa.SignASN1(rand.Reader, k.privKey, h.Sum(nil))
			require.NoError(t, err)

			tle := &rekorv1.TransparencyLogEntry{
				LogIndex: baseEntry.LogIndex(),
				LogId: &v1.LogId{
					KeyId: k.logID,
				},
				KindVersion: &rekorv1.KindVersion{
					Kind:    "intoto",
					Version: "0.0.2",
				},
				IntegratedTime:    integratedTime.Unix(),
				CanonicalizedBody: bodyBytes,
				InclusionPromise: &rekorv1.InclusionPromise{
					SignedEntryTimestamp: setSig,
				},
			}
			entry, err := tlog.ParseTransparencyLogEntry(tle)
			require.NoError(t, err)

			wrapped := &customRekorV1TlogEntity{
				TestEntity: baseEntity,
				entry:      entry,
			}

			ts, err := verify.VerifyTlogEntry(wrapped, trustedRoot, 1, true)
			assert.NoError(t, err)
			assert.Len(t, ts, 1)
		})
	}
}

func TestVerifyBundlesAcrossRekorV1Shards(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("hello sharded rekor")
	artifactDigest := sha256.Sum256(artifact)
	baseEntity, err := virtualSigstore.Sign("foo@example.com", "issuer", artifact)
	require.NoError(t, err)

	sigContent, err := baseEntity.SignatureContent()
	require.NoError(t, err)
	msgSig := sigContent.MessageSignatureContent()
	require.NotNil(t, msgSig)

	verContent, err := baseEntity.VerificationContent()
	require.NoError(t, err)
	leafCert := verContent.Certificate()
	require.NotNil(t, leafCert)

	baseEntries, err := baseEntity.TlogEntries()
	require.NoError(t, err)
	require.Len(t, baseEntries, 1)
	baseEntry := baseEntries[0]
	bodyBytes, err := base64.StdEncoding.DecodeString(baseEntry.Body().(string))
	require.NoError(t, err)

	var caCerts []*v1.X509Certificate
	for _, certAuth := range virtualSigstore.FulcioCertificateAuthorities() {
		fulcioCA, ok := certAuth.(*root.FulcioCertificateAuthority)
		require.True(t, ok)
		for _, inter := range fulcioCA.Intermediates {
			caCerts = append(caCerts, &v1.X509Certificate{RawBytes: inter.Raw})
		}
		caCerts = append(caCerts, &v1.X509Certificate{RawBytes: fulcioCA.Root.Raw})
	}

	p256PrivKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256PubBytes, err := x509.MarshalPKIXPublicKey(&p256PrivKey.PublicKey)
	require.NoError(t, err)

	p384PrivKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384PubBytes, err := x509.MarshalPKIXPublicKey(&p384PrivKey.PublicKey)
	require.NoError(t, err)

	baseTime := leafCert.NotBefore

	type shard struct {
		name       string
		privKey    *ecdsa.PrivateKey
		pubBytes   []byte
		hashFunc   crypto.Hash
		keyDetails v1.PublicKeyDetails
		logID      []byte
		validStart time.Time
		validEnd   time.Time
		entryTime  time.Time
	}

	shards := make([]shard, 4)
	for i := range 3 {
		logIDHash := sha256.Sum256([]byte(fmt.Sprintf("rekor-p256-shard-%d", i)))
		validStart := baseTime.Add(time.Duration(i) * time.Minute)
		shards[i] = shard{
			name:       fmt.Sprintf("p256_shard_%d", i),
			privKey:    p256PrivKey,
			pubBytes:   p256PubBytes,
			hashFunc:   crypto.SHA256,
			keyDetails: v1.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
			logID:      logIDHash[:],
			validStart: validStart,
			validEnd:   validStart.Add(time.Minute),
			entryTime:  validStart.Add(30 * time.Second),
		}
	}
	p384LogIDHash := sha256.Sum256([]byte("rekor-p384-shard-3"))
	p384Start := baseTime.Add(3 * time.Minute)
	shards[3] = shard{
		name:       "p384_shard_3",
		privKey:    p384PrivKey,
		pubBytes:   p384PubBytes,
		hashFunc:   crypto.SHA384,
		keyDetails: v1.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384,
		logID:      p384LogIDHash[:],
		validStart: p384Start,
		validEnd:   p384Start.Add(time.Minute),
		entryTime:  p384Start.Add(30 * time.Second),
	}

	var tlogInstances []*prototrustroot.TransparencyLogInstance
	for _, s := range shards {
		tlogInstances = append(tlogInstances, &prototrustroot.TransparencyLogInstance{
			BaseUrl:       "https://rekor.example.com",
			HashAlgorithm: v1.HashAlgorithm_SHA2_256,
			PublicKey: &v1.PublicKey{
				RawBytes:   s.pubBytes,
				KeyDetails: s.keyDetails,
				ValidFor: &v1.TimeRange{
					Start: timestamppb.New(s.validStart),
					End:   timestamppb.New(s.validEnd),
				},
			},
			LogId: &v1.LogId{
				KeyId: s.logID,
			},
		})
	}

	trustedRoot, err := root.NewTrustedRootFromProtobuf(&prototrustroot.TrustedRoot{
		MediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		CertificateAuthorities: []*prototrustroot.CertificateAuthority{
			{
				Uri: "https://fulcio.example.com",
				CertChain: &v1.X509CertificateChain{
					Certificates: caCerts,
				},
				ValidFor: &v1.TimeRange{
					Start: timestamppb.New(baseTime.Add(-time.Hour)),
					End:   timestamppb.New(baseTime.Add(time.Hour)),
				},
			},
		},
		Tlogs: tlogInstances,
	})
	require.NoError(t, err)

	verifier, err := verify.NewVerifier(trustedRoot, verify.WithTransparencyLog(1), verify.WithIntegratedTimestamps(1))
	require.NoError(t, err)

	certID, err := verify.NewShortCertificateIdentity("issuer", "", "foo@example.com", "")
	require.NoError(t, err)

	for i, s := range shards {
		t.Run(s.name, func(t *testing.T) {
			policy := verify.NewPolicy(
				verify.WithArtifact(bytes.NewReader(artifact)),
				verify.WithCertificateIdentity(certID),
			)
			logIndex := int64(i + 1)
			payload := tlog.RekorPayload{
				Body:           baseEntry.Body(),
				IntegratedTime: s.entryTime.Unix(),
				LogIndex:       logIndex,
				LogID:          hex.EncodeToString(s.logID),
			}
			contents, err := json.Marshal(payload)
			require.NoError(t, err)
			canonicalized, err := jsoncanonicalizer.Transform(contents)
			require.NoError(t, err)

			h := s.hashFunc.New()
			_, err = h.Write(canonicalized)
			require.NoError(t, err)
			setSig, err := ecdsa.SignASN1(rand.Reader, s.privKey, h.Sum(nil))
			require.NoError(t, err)

			pbBundle := &protobundle.Bundle{
				MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &v1.X509CertificateChain{
							Certificates: []*v1.X509Certificate{
								{RawBytes: leafCert.Raw},
							},
						},
					},
					TlogEntries: []*rekorv1.TransparencyLogEntry{
						{
							LogIndex: logIndex,
							LogId: &v1.LogId{
								KeyId: s.logID,
							},
							KindVersion: &rekorv1.KindVersion{
								Kind:    "hashedrekord",
								Version: "0.0.1",
							},
							IntegratedTime:    s.entryTime.Unix(),
							CanonicalizedBody: bodyBytes,
							InclusionPromise: &rekorv1.InclusionPromise{
								SignedEntryTimestamp: setSig,
							},
						},
					},
				},
				Content: &protobundle.Bundle_MessageSignature{
					MessageSignature: &v1.MessageSignature{
						MessageDigest: &v1.HashOutput{
							Algorithm: v1.HashAlgorithm_SHA2_256,
							Digest:    artifactDigest[:],
						},
						Signature: msgSig.Signature(),
					},
				},
			}

			b, err := bundle.NewBundle(pbBundle)
			require.NoError(t, err)

			result, err := verifier.Verify(b, policy)
			assert.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}
