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

package verify_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	tsx509 "github.com/sigstore/timestamp-authority/v2/pkg/x509"
	"google.golang.org/protobuf/encoding/protojson"
)

var FuzzSkipArtifactAndIdentitiesPolicy = verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithoutIdentitiesUnsafe())

const maxFuzzInputSize = 64 * 1024

// These targets perform several encodings and cryptographic operations over
// their inputs. Bound the generated data so large inputs cannot exhaust the
// fuzzer's per-input timeout.
func skipLargeFuzzInput(t *testing.T, inputSize int) {
	t.Helper()
	if inputSize > maxFuzzInputSize {
		t.Skip()
	}
}

/*
Tests VerifySignedTimestamp with an entity that contains
a randomized email and statement
*/
func FuzzVerifySignedTimestampWithoutThreshold(f *testing.F) {
	f.Fuzz(func(t *testing.T, email string, statement []byte) {
		skipLargeFuzzInput(t, len(email)+len(statement))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email,
			"issuer",
			statement)
		if err != nil {
			t.Skip()
		}
		//nolint:errcheck
		verify.VerifySignedTimestamp(entity, virtualSigstore)
	})
}

/*
Tests VerifySignedTimestampWithThreshold with an entity
that contains a randomized email, statement and a randomized
threshold
*/
func FuzzVerifySignedTimestampWithThreshold(f *testing.F) {
	f.Fuzz(func(t *testing.T, email string,
		statement []byte,
		threshold int) {
		skipLargeFuzzInput(t, len(email)+len(statement))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email,
			"issuer",
			statement)
		if err != nil {
			t.Skip()
		}
		//nolint:errcheck
		verify.VerifySignedTimestampWithThreshold(entity,
			virtualSigstore,
			threshold)
	})
}

/*
Tests VerifyTlogEntry with an entity
that contains a randomized email and statement and
a randomized log threshold and integrated time
*/
func FuzzVerifyTlogEntry(f *testing.F) {
	f.Fuzz(func(t *testing.T, email string,
		statement []byte,
		logThreshold int,
		trustIntegratedTime bool) {
		skipLargeFuzzInput(t, len(email)+len(statement))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email,
			"issuer",
			statement)
		if err != nil {
			t.Skip()
		}
		//nolint:errcheck
		verify.VerifyTlogEntry(entity,
			virtualSigstore,
			logThreshold,
			trustIntegratedTime)
	})
}

/*
Tests Verify with an entity that contains a randomized
email and statement and a randomized root
*/
func FuzzVerifier(f *testing.F) {
	f.Fuzz(func(t *testing.T, trustedrootJSON,
		bundleBytes []byte) {
		trustedRoot, err := root.NewTrustedRootFromJSON(trustedrootJSON)
		if err != nil || trustedRoot == nil {
			t.Skip()
		}
		var b protobundle.Bundle
		err = protojson.Unmarshal(bundleBytes, &b)
		if err != nil {
			t.Skip()
		}
		entity, err := bundle.NewBundle(&b)
		if err != nil {
			t.Skip()
		}
		v, err := verify.NewVerifier(trustedRoot,
			verify.WithTransparencyLog(1),
			verify.WithObserverTimestamps(1))
		if err != nil {
			t.Fatal(err)
		}
		//nolint:errcheck
		v.Verify(entity, FuzzSkipArtifactAndIdentitiesPolicy)
	})
}

/*
Tests VerifySignature with a sigContent and verificationsContent
from an entity that contains a randomized email and statement.
*/
func FuzzVerifySignatureWithoutArtifactOrDigest(f *testing.F) {
	f.Fuzz(func(t *testing.T, email string, statement []byte) {
		skipLargeFuzzInput(t, len(email)+len(statement))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email, "issuer", statement)
		if err != nil {
			t.Skip()
		}
		sigContent, err := entity.SignatureContent()
		if err != nil {
			t.Fatal(err)
		}

		verificationContent, err := entity.VerificationContent()
		if err != nil {
			t.Fatal(err)
		}
		//nolint:errcheck
		verify.VerifySignature(sigContent, verificationContent, virtualSigstore)
	})
}

/*
Tests VerifySignatureWithArtifact with a sigContent and
verificationsContent from an entity that contains a randomized
email and statement. The fuzzer also creates an artifact from
random bytes
*/
func FuzzVerifySignatureWithArtifactWithoutDigest(f *testing.F) {
	f.Fuzz(func(t *testing.T, email string,
		statement,
		artifactBytes []byte) {
		skipLargeFuzzInput(t, len(email)+len(statement)+len(artifactBytes))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email, "issuer", statement)
		if err != nil {
			t.Skip()
		}
		sigContent, err := entity.SignatureContent()
		if err != nil {
			t.Fatal(err)
		}

		verificationContent, err := entity.VerificationContent()
		if err != nil {
			t.Fatal(err)
		}
		artifacts := []io.Reader{bytes.NewReader(artifactBytes)}
		//nolint:errcheck
		verify.VerifySignatureWithArtifacts(sigContent,
			verificationContent,
			virtualSigstore,
			artifacts)
	})
}

/*
Tests VerifySignatureWithArtifactDigest with a sigContent and
verificationsContent from an entity that contains a randomized
email and statement. The fuzzer also passes a digest from
random bytes and a random string for the algorithm
*/
func FuzzVerifySignatureWithArtifactDigest(f *testing.F) {
	f.Fuzz(func(t *testing.T, email,
		artifactDigestAlgorithm string,
		statement, artifactDigest []byte) {
		skipLargeFuzzInput(t, len(email)+len(artifactDigestAlgorithm)+len(statement)+len(artifactDigest))
		virtualSigstore, err := ca.NewVirtualSigstore()
		if err != nil {
			t.Fatal(err)
		}
		entity, err := virtualSigstore.Attest(email, "issuer", statement)
		if err != nil {
			t.Skip()
		}
		sigContent, err := entity.SignatureContent()
		if err != nil {
			t.Fatal(err)
		}

		verificationContent, err := entity.VerificationContent()
		if err != nil {
			t.Fatal(err)
		}
		artifactDigests := []verify.ArtifactDigest{{
			Algorithm: artifactDigestAlgorithm,
			Digest:    artifactDigest,
		}}
		//nolint:errcheck
		verify.VerifySignatureWithArtifactDigests(sigContent,
			verificationContent,
			virtualSigstore,
			artifactDigests)
	})
}

// pqcFuzzSigner has everything needed to sign and verify key and PKI bundles. It
// implements http.RoundTripper to handle timestamp requests.
type pqcFuzzSigner struct {
	keypair *sign.MLDSAKeypair
	leaf    []byte
	tsaLeaf *x509.Certificate
	tsaKey  crypto.Signer
	trusted root.TrustedMaterial
}

var newPQCFuzzSigner = sync.OnceValues(func() (*pqcFuzzSigner, error) {
	keypair, err := sign.NewMLDSAKeypair()
	if err != nil {
		return nil, err
	}
	keyVerifier, err := signature.LoadVerifier(keypair.GetPublicKey(), crypto.Hash(0))
	if err != nil {
		return nil, err
	}

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	// Use long-lived certificates, since fuzzers can run for a long time
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().AddDate(10, 0, 0)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:   big.NewInt(2),
		EmailAddresses: []string{"foo@example.com"},
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, caCert, keypair.GetPublicKey(), caKey)
	if err != nil {
		return nil, err
	}

	tsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	timestampingEKU, err := asn1.Marshal([]asn1.ObjectIdentifier{tsx509.EKUTimestampingOID})
	if err != nil {
		return nil, err
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// The extended key usage must be critical in timestamping certificates
		ExtraExtensions: []pkix.Extension{{Id: tsx509.EKUOID, Critical: true, Value: timestampingEKU}},
	}, caCert, tsaKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	tsaLeaf, err := x509.ParseCertificate(tsaDER)
	if err != nil {
		return nil, err
	}

	trustedRoot, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: caCert}}, nil,
		[]root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{Root: caCert, Leaf: tsaLeaf}}, nil)
	if err != nil {
		return nil, err
	}
	return &pqcFuzzSigner{
		keypair: keypair,
		leaf:    leaf,
		tsaLeaf: tsaLeaf,
		tsaKey:  tsaKey,
		trusted: root.TrustedMaterialCollection{
			trustedRoot,
			root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(keyVerifier, time.Time{}, time.Time{})),
		},
	}, nil
})

func (s *pqcFuzzSigner) GetCertificate(context.Context, sign.Keypair, *sign.CertificateProviderOptions) ([]byte, error) {
	return bytes.Clone(s.leaf), nil
}

func (s *pqcFuzzSigner) RoundTrip(httpReq *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(httpReq.Body)
	if err != nil {
		return nil, err
	}
	req, err := timestamp.ParseRequest(body)
	if err != nil {
		return nil, err
	}
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm: req.HashAlgorithm,
		HashedMessage: req.HashedMessage,
		Time:          time.Now(),
		Policy:        tsx509.PolicyOIDPQC,
	}).CreateResponseWithOpts(s.tsaLeaf, s.tsaKey, crypto.SHA512)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(bytes.NewReader(resp))}, nil
}

func (s *pqcFuzzSigner) timestampAuthorities() []*sign.TimestampAuthority {
	return []*sign.TimestampAuthority{sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{
		URL:       "https://tsa.example.com",
		Transport: s,
	})}
}

// pqcFuzzContent returns the content to sign and a policy that accepts it.
func pqcFuzzContent(data []byte, dsse bool, identity verify.PolicyOption) (sign.Content, verify.PolicyBuilder) {
	if dsse {
		return &sign.DSSEData{Data: data, PayloadType: "application/vnd.in-toto+json"},
			verify.NewPolicy(verify.WithoutArtifactUnsafe(), identity)
	}
	return &sign.PlainData{DataReader: bytes.NewReader(data)}, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(data)), identity)
}

// changeByte XORs one byte of data with mask. The index wraps around.
func changeByte(data []byte, index uint, mask byte) {
	data[index%uint(len(data))] ^= mask
}

/*
Tests KeyVerifier with a bundle for random data, after changing
one byte of the signature and one byte of the timestamp
*/
func FuzzKeyVerifier(f *testing.F) {
	f.Add([]byte("hello world"), false, uint(0), byte(0), uint(0), byte(0))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1"}`), true, uint(0), byte(0), uint(0), byte(0))
	f.Fuzz(func(t *testing.T, data []byte, dsse bool, sigIndex uint, sigMask byte, tsIndex uint, tsMask byte) {
		skipLargeFuzzInput(t, len(data))
		signer, err := newPQCFuzzSigner()
		if err != nil {
			t.Fatal(err)
		}
		content, policy := pqcFuzzContent(data, dsse, verify.WithKey())
		b, err := sign.KeyBundle(content, signer.keypair, sign.KeyBundleOptions{TimestampAuthorities: signer.timestampAuthorities()})
		if err != nil {
			t.Skip()
		}
		material := b.GetVerificationMaterial().GetPublicKey()
		changeByte(material.GetSignature().GetSignature(), sigIndex, sigMask)
		changeByte(material.GetTimestamps().GetRfc3161Timestamps()[0].GetSignedTimestamp(), tsIndex, tsMask)

		entity, err := bundle.NewBundleV2(b)
		if err != nil {
			t.Fatal(err)
		}
		v, err := verify.NewKeyVerifier(signer.trusted, verify.WithKeySignedTimestamps(1))
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(entity, policy)
		if sigMask != 0 && err == nil {
			t.Fatal("verified a bundle with a changed signature")
		}
		if sigMask == 0 && tsMask == 0 && !dsse && err != nil {
			t.Fatalf("failed to verify an unchanged bundle: %v", err)
		}
	})
}

/*
Tests PKIVerifier with a bundle for random data, after changing
one byte each of the certificate, signature and timestamp
*/
func FuzzPKIVerifier(f *testing.F) {
	f.Add([]byte("hello world"), false, uint(0), byte(0), uint(0), byte(0), uint(0), byte(0))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1"}`), true, uint(0), byte(0), uint(0), byte(0), uint(0), byte(0))
	f.Fuzz(func(t *testing.T, data []byte, dsse bool, certIndex uint, certMask byte, sigIndex uint, sigMask byte, tsIndex uint, tsMask byte) {
		skipLargeFuzzInput(t, len(data))
		signer, err := newPQCFuzzSigner()
		if err != nil {
			t.Fatal(err)
		}
		content, policy := pqcFuzzContent(data, dsse, verify.WithoutIdentitiesUnsafe())
		b, err := sign.PKIBundle(content, signer.keypair, sign.PKIBundleOptions{
			CertificateProvider:  signer,
			TimestampAuthorities: signer.timestampAuthorities(),
		})
		if err != nil {
			t.Skip()
		}
		material := b.GetVerificationMaterial().GetCertificate()
		changeByte(material.GetCertificate().GetRawBytes(), certIndex, certMask)
		changeByte(material.GetSignature().GetSignature(), sigIndex, sigMask)
		changeByte(material.GetTimestamps().GetRfc3161Timestamps()[0].GetSignedTimestamp(), tsIndex, tsMask)

		entity, err := bundle.NewBundleV2(b)
		if err != nil {
			t.Skip()
		}
		v, err := verify.NewPKIVerifier(signer.trusted)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(entity, policy)
		if (certMask != 0 || sigMask != 0) && err == nil {
			t.Fatal("verified a bundle with a changed certificate or signature")
		}
		if certMask == 0 && sigMask == 0 && tsMask == 0 && !dsse && err != nil {
			t.Fatalf("failed to verify an unchanged bundle: %v", err)
		}
	})
}
