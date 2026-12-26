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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/url"
	"slices"
	"testing"
	"time"

	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/internal/pqctest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pkiMaterial struct {
	tsaMaterial
	cas []root.CertificateAuthority
}

func (m *pkiMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority { return m.cas }

func newPKIBundle(t *testing.T, payload *bundleV2.Payload, sig []byte, leaf *x509.Certificate, intermediates []*x509.Certificate, timestamps ...[]byte) *bundle.BundleV2 {
	t.Helper()
	certificate := &bundleV2.Certificate{
		Certificate: &protocommon.X509Certificate{RawBytes: leaf.Raw},
		Signature:   &bundleV2.Signature{Signature: sig},
		Timestamps:  timestampData(timestamps),
	}
	if len(intermediates) > 0 {
		certificate.Intermediates = &protocommon.X509CertificateChain{}
		for _, cert := range intermediates {
			certificate.Intermediates.Certificates = append(certificate.Intermediates.Certificates, &protocommon.X509Certificate{RawBytes: cert.Raw})
		}
	}
	return newBundleV2(t, payload, &bundleV2.VerificationMaterial{
		Content: &bundleV2.VerificationMaterial_Certificate{Certificate: certificate},
	})
}

func certificateIdentity(t *testing.T, issuer, san string) verify.PolicyOption {
	t.Helper()
	certID, err := verify.NewShortCertificateIdentity(issuer, "", san, "")
	require.NoError(t, err)
	return verify.WithCertificateIdentity(certID)
}

func TestPKIVerifier_Verify(t *testing.T) {
	ca := pqctest.NewCA(t)
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	verifier, err := verify.NewPKIVerifier(&pkiMaterial{
		authorities: []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority},
		cas:         []root.CertificateAuthority{&ca.FulcioCertificateAuthority},
	})
	require.NoError(t, err)
	identity := certificateIdentity(t, "https://issuer.example.com", "foo@example.com")

	for _, params := range mldsaParams {
		t.Run(params.String(), func(t *testing.T) {
			key := generateMLDSAKey(t, params)
			leaf := ca.Issue(t, key.Public(), nil)

			sig := signV2(t, key, testArtifact)
			b := newPKIBundle(t, nil, sig, leaf, nil, tsa.Timestamp(t, sig, time.Now()))
			for _, artifactPolicy := range []verify.ArtifactPolicyOption{
				verify.WithArtifact(bytes.NewReader(testArtifact)),
				withArtifact,
			} {
				result, err := verifier.Verify(b, verify.NewPolicy(artifactPolicy, identity))
				require.NoError(t, err)
				assert.True(t, result.Verified)
				assert.Len(t, result.Timestamps, 1)
				assert.Nil(t, result.Statement)
				assert.Equal(t, "foo@example.com", result.VerifiedIdentity.SubjectAlternativeName.SubjectAlternativeName)
				require.NotNil(t, result.Certificate)
				assert.Equal(t, "foo@example.com", result.Certificate.SubjectAlternativeName)
				assert.Equal(t, "https://issuer.example.com", result.Certificate.Issuer)
			}

			payload, pae := statementPayload(testArtifact)
			sig = signV2(t, key, pae)
			b = newPKIBundle(t, payload, sig, leaf, nil, tsa.Timestamp(t, sig, time.Now()))
			for _, artifactPolicy := range []verify.ArtifactPolicyOption{withArtifact, verify.WithoutArtifactUnsafe()} {
				result, err := verifier.Verify(b, verify.NewPolicy(artifactPolicy, identity))
				require.NoError(t, err)
				assert.Equal(t, "https://example.com/predicate", result.Statement.GetPredicateType())
			}
		})
	}
}

func TestPKIVerifier_Verify_Rejects(t *testing.T) {
	ca := pqctest.NewCA(t)
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	verifier, err := verify.NewPKIVerifier(&pkiMaterial{
		authorities: []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority},
		cas:         []root.CertificateAuthority{&ca.FulcioCertificateAuthority},
	})
	require.NoError(t, err)

	key := generateMLDSAKey(t, mldsa.MLDSA65())
	leaf := ca.Issue(t, key.Public(), nil)
	signed := func(payload *bundleV2.Payload, sig []byte) *bundle.BundleV2 {
		return newPKIBundle(t, payload, sig, leaf, nil, tsa.Timestamp(t, sig, time.Now()))
	}
	sig := signV2(t, key, testArtifact)
	changedSig := slices.Clone(sig)
	changedSig[0] ^= 0xff
	loggedSig, err := key.Sign(rand.Reader, append([]byte("c2sp.org/idleaf-tlog\x00"), sha256Sum(sha256Sum(testArtifact))...), nil)
	require.NoError(t, err)
	_, pae := statementPayload(testArtifact)
	otherPayload, otherPAE := statementPayload([]byte("other"))

	classicalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	classicalLeaf := ca.Issue(t, classicalKey.Public(), nil)

	identity := certificateIdentity(t, "https://issuer.example.com", "foo@example.com")
	policy := verify.NewPolicy(withArtifact, identity)

	for _, tc := range []struct {
		name   string
		bundle *bundle.BundleV2
		policy verify.PolicyBuilder
		want   string
	}{
		{"changed artifact", signed(nil, sig), verify.NewPolicy(verify.WithArtifact(bytes.NewReader([]byte("changed"))), identity), "failed to verify signature"},
		{"changed digest", signed(nil, sig), verify.NewPolicy(verify.WithArtifactDigest("sha256", sha256Sum([]byte("changed"))), identity), "failed to verify signature"},
		{"changed signature", signed(nil, changedSig), policy, "failed to verify signature"},
		{"changed payload", signed(otherPayload, signV2(t, key, pae)), verify.NewPolicy(verify.WithoutArtifactUnsafe(), identity), "failed to verify signature"},
		{"statement about another artifact", signed(otherPayload, signV2(t, key, otherPAE)), policy, "digest"},
		{"signature for the transparency log flow", signed(nil, loggedSig), policy, "failed to verify signature"},
		{"signature with a different key", signed(nil, signV2(t, generateMLDSAKey(t, mldsa.MLDSA65()), testArtifact)), policy, "failed to verify signature"},
		{"managed key bundle", newKeyBundle(t, nil, sig), policy, "not signed with a certificate"},
		{"transparency log proof bundle", newLogProofBundle(t), policy, "not signed with a certificate"},
		{"classical certificate", newPKIBundle(t, nil, sig, classicalLeaf, nil, tsa.Timestamp(t, sig, time.Now())), policy, "must have an ML-DSA public key"},
		{"wrong subject", signed(nil, sig), verify.NewPolicy(withArtifact, certificateIdentity(t, "https://issuer.example.com", "bar@example.com")), "failed to verify certificate identity"},
		{"wrong issuer", signed(nil, sig), verify.NewPolicy(withArtifact, certificateIdentity(t, "https://other.example.com", "foo@example.com")), "failed to verify certificate identity"},
		{"key policy", signed(nil, sig), verify.NewPolicy(withArtifact, verify.WithKey()), "expected key signature"},
		{"context policy", signed(nil, sig), verify.NewPolicy(withArtifact, verify.WithKey(), verify.WithContext(sha256Sum(nil))), "expected key signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier.Verify(tc.bundle, tc.policy)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// chainlessCA accepts any certificate but doesn't return a chain.
type chainlessCA struct{}

func (*chainlessCA) Verify(*x509.Certificate, time.Time) ([][]*x509.Certificate, error) {
	return nil, nil
}

func TestPKIVerifier_Verify_CertificateAuthorities(t *testing.T) {
	ca := pqctest.NewCA(t)
	other := pqctest.NewCA(t)
	classicalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// ECDSA root with the same ML-DSA intermediate key as ca
	classicalRoot := pqctest.NewCAWithKeys(t, classicalKey, ca.IntermediateKey)
	mldsaRootKey := generateMLDSAKey(t, mldsa.MLDSA65())
	classicalIntermediate := pqctest.NewCAWithKeys(t, mldsaRootKey, classicalKey)

	rootOnly := &root.FulcioCertificateAuthority{Root: ca.Root}
	expired := &root.FulcioCertificateAuthority{Root: ca.Root, Intermediates: ca.Intermediates, ValidityPeriodEnd: time.Now().Add(-time.Hour)}
	bothChains := &root.FulcioCertificateAuthority{Root: ca.Root, Intermediates: append(slices.Clone(classicalRoot.Intermediates), ca.Intermediates...)}

	for _, tc := range []struct {
		name          string
		issuer        *pqctest.CA
		cas           []root.CertificateAuthority
		intermediates []*x509.Certificate
		wantErr       string
	}{
		{"intermediate only in the bundle", ca, []root.CertificateAuthority{rootOnly}, ca.Intermediates, ""},
		{"unrelated intermediates in the bundle", ca, []root.CertificateAuthority{rootOnly}, slices.Concat(other.Intermediates, classicalRoot.Intermediates, ca.Intermediates), ""},
		{"intermediate missing", ca, []root.CertificateAuthority{rootOnly}, nil, "leaf certificate verification failed"},
		{"untrusted CA", ca, []root.CertificateAuthority{&other.FulcioCertificateAuthority}, ca.Intermediates, "leaf certificate verification failed"},
		{"CA outside its validity period", ca, []root.CertificateAuthority{expired}, nil, "leaf certificate verification failed"},
		{"no CAs", ca, nil, nil, "leaf certificate verification failed"},
		{"classical root", ca, []root.CertificateAuthority{&classicalRoot.FulcioCertificateAuthority}, nil, "must use ML-DSA"},
		{"classical intermediate", classicalIntermediate, []root.CertificateAuthority{&classicalIntermediate.FulcioCertificateAuthority}, nil, "must use ML-DSA"},
		{"classical root before ML-DSA root", ca, []root.CertificateAuthority{&classicalRoot.FulcioCertificateAuthority, &ca.FulcioCertificateAuthority}, nil, ""},
		{"ML-DSA root before classical root", ca, []root.CertificateAuthority{&ca.FulcioCertificateAuthority, &classicalRoot.FulcioCertificateAuthority}, nil, ""},
		{"intermediates from two roots", ca, []root.CertificateAuthority{bothChains}, nil, ""},
		{"CA that returns no chains", ca, []root.CertificateAuthority{&chainlessCA{}}, nil, "leaf certificate verification failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tsa := pqctest.NewTSA(t, "https://tsa.example.com")
			key := generateMLDSAKey(t, mldsa.MLDSA44())
			sig := signV2(t, key, testArtifact)
			b := newPKIBundle(t, nil, sig, tc.issuer.Issue(t, key.Public(), nil), tc.intermediates, tsa.Timestamp(t, sig, time.Now()))

			verifier, err := verify.NewPKIVerifier(&pkiMaterial{
				authorities: []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority},
				cas:         tc.cas,
			})
			require.NoError(t, err)
			_, err = verifier.Verify(b, verify.NewPolicy(withArtifact, verify.WithoutIdentitiesUnsafe()))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestPKIVerifier_Verify_CertificateProfile(t *testing.T) {
	ca := pqctest.NewCA(t)
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	verifier, err := verify.NewPKIVerifier(&pkiMaterial{
		authorities: []root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority},
		cas:         []root.CertificateAuthority{&ca.FulcioCertificateAuthority},
	})
	require.NoError(t, err)

	otherNameSAN, err := cryptoutils.MarshalOtherNameSAN("foo!example.com", true)
	require.NoError(t, err)
	uri, err := url.Parse("https://example.com/workload")
	require.NoError(t, err)
	unsafe := verify.WithoutIdentitiesUnsafe()

	for _, tc := range []struct {
		name    string
		modify  func(*x509.Certificate)
		policy  verify.PolicyOption
		wantSAN string
		wantErr string
	}{
		{"email without issuer", func(c *x509.Certificate) { c.ExtraExtensions = nil }, unsafe, "foo@example.com", ""},
		{"email without issuer, identity policy", func(c *x509.Certificate) { c.ExtraExtensions = nil }, certificateIdentity(t, "https://issuer.example.com", "foo@example.com"), "", "failed to verify certificate identity"},
		{"URI", func(c *x509.Certificate) { c.EmailAddresses, c.URIs = nil, []*url.URL{uri} }, unsafe, uri.String(), ""},
		{"OtherName", func(c *x509.Certificate) {
			c.EmailAddresses = nil
			c.ExtraExtensions = append(c.ExtraExtensions, *otherNameSAN)
		}, unsafe, "", "must have an email or URI subject alternative name"},
		{"DNS name", func(c *x509.Certificate) { c.EmailAddresses, c.DNSNames = nil, []string{"example.com"} }, unsafe, "", "must have an email or URI subject alternative name"},
		{"unknown critical extension", func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}})
		}, unsafe, "", "failed to verify leaf certificate"},
		{"server authentication certificate", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, unsafe, "", "must have the code signing extended key usage"},
		{"no extended key usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, unsafe, "", "must have the code signing extended key usage"},
		{"no key usage", func(c *x509.Certificate) { c.KeyUsage = 0 }, unsafe, "foo@example.com", ""},
		{"key encipherment certificate", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }, unsafe, "", "must allow digital signatures"},
		{"CA certificate", func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }, unsafe, "", "must not be a CA certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := generateMLDSAKey(t, mldsa.MLDSA44())
			sig := signV2(t, key, testArtifact)
			b := newPKIBundle(t, nil, sig, ca.Issue(t, key.Public(), tc.modify), nil, tsa.Timestamp(t, sig, time.Now()))
			result, err := verifier.Verify(b, verify.NewPolicy(withArtifact, tc.policy))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantSAN, result.Certificate.SubjectAlternativeName)
		})
	}
}

func TestPKIVerifier_Verify_Timestamps(t *testing.T) {
	ca := pqctest.NewCA(t)
	key := generateMLDSAKey(t, mldsa.MLDSA44())
	sig := signV2(t, key, testArtifact)
	now := time.Now()
	cas := []root.CertificateAuthority{&ca.FulcioCertificateAuthority}

	run := func(notAfter time.Time, tc timestampCase) {
		t.Run(tc.name, func(t *testing.T) {
			leaf := ca.Issue(t, key.Public(), func(c *x509.Certificate) { c.NotAfter = notAfter })
			verifier, err := verify.NewPKIVerifier(&pkiMaterial{
				authorities: tc.authorities,
				cas:         cas,
			}, verify.WithPKISignedTimestamps(tc.threshold))
			require.NoError(t, err)
			result, err := verifier.Verify(newPKIBundle(t, nil, sig, leaf, nil, tc.timestamps...), verify.NewPolicy(withArtifact, verify.WithoutIdentitiesUnsafe()))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, result.Timestamps, len(tc.timestamps))
		})
	}

	for _, tc := range timestampCases(t, sig) {
		run(now.Add(time.Minute), tc)
	}

	tsaA := pqctest.NewTSA(t, "https://a.example.com")
	tsaB := pqctest.NewTSA(t, "https://b.example.com")
	authorities := []root.TimestampingAuthority{&tsaA.SigstoreTimestampingAuthority, &tsaB.SigstoreTimestampingAuthority}
	before, after := tsaA.Timestamp(t, sig, now.Add(-40*time.Second)), tsaB.Timestamp(t, sig, now)
	expired := now.Add(-20 * time.Second)
	run(expired, timestampCase{"expired certificate, timestamp from before", 1, [][]byte{before}, authorities, ""})
	run(expired, timestampCase{"expired certificate, timestamp from after", 1, [][]byte{after}, authorities, "failed to verify leaf certificate"})
	run(expired, timestampCase{"expired certificate, one of two timestamps from after", 1, [][]byte{before, after}, authorities, "failed to verify leaf certificate"})
}
