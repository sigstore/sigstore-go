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

//go:build e2e

package e2e

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

const inTotoPayloadType = "application/vnd.in-toto+json"

var pqcArtifact = []byte("hello world")

// newStatement returns an in-toto statement for the artifact.
func newStatement(artifact []byte) []byte {
	digest := sha256.Sum256(artifact)
	return fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"artifact","digest":{"sha256":"%s"}}],"predicateType":"something","predicate":{}}`, hex.EncodeToString(digest[:]))
}

// signableContents returns the artifact as plain content and as a DSSE envelope.
// These are functions because content can only be read once.
func signableContents(artifact []byte) map[string]func() sign.Content {
	return map[string]func() sign.Content{
		"artifact": func() sign.Content { return &sign.PlainData{DataReader: bytes.NewReader(artifact)} },
		"dsse": func() sign.Content {
			return &sign.DSSEData{Data: newStatement(artifact), PayloadType: inTotoPayloadType}
		},
	}
}

func requireEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	require.NotEmpty(t, value, "must set %s", name)
	return value
}

func httpGet(t *testing.T, url string) []byte {
	t.Helper()
	resp, err := http.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return body
}

// pqcTrustedRoot fetches the certificate chains from Fulcio and the timestamp
// authority and creates a trusted root with them.
func pqcTrustedRoot(t *testing.T, fulcioURL, tsaURL string) *root.TrustedRoot {
	t.Helper()
	var trustBundle struct {
		Chains []struct {
			Certificates []string `json:"certificates"`
		} `json:"chains"`
	}
	require.NoError(t, json.Unmarshal(httpGet(t, fulcioURL+"/api/v2/trustBundle"), &trustBundle))
	require.Len(t, trustBundle.Chains, 1)
	caCerts, err := cryptoutils.UnmarshalCertificatesFromPEM([]byte(strings.Join(trustBundle.Chains[0].Certificates, "\n")))
	require.NoError(t, err)
	tsaCerts, err := cryptoutils.UnmarshalCertificatesFromPEM(httpGet(t, tsaURL+"/api/v1/timestamp/certchain"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(tsaCerts), 2)

	rootOf := func(certs []*x509.Certificate) *x509.Certificate { return certs[len(certs)-1] }
	created, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{&root.FulcioCertificateAuthority{
			Root:                rootOf(caCerts),
			Intermediates:       caCerts[:len(caCerts)-1],
			ValidityPeriodStart: rootOf(caCerts).NotBefore,
			URI:                 fulcioURL,
		}}, nil,
		[]root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
			Root:                rootOf(tsaCerts),
			Intermediates:       tsaCerts[1 : len(tsaCerts)-1],
			Leaf:                tsaCerts[0],
			ValidityPeriodStart: rootOf(tsaCerts).NotBefore,
			URI:                 tsaURL,
		}}, nil)
	require.NoError(t, err)
	trustedRootJSON, err := created.MarshalJSON()
	require.NoError(t, err)
	trustedRoot, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	require.NoError(t, err)
	return trustedRoot
}

func newPQCKeypair(t *testing.T, params mldsa.Parameters) *sign.MLDSAKeypair {
	t.Helper()
	keypair, err := sign.NewMLDSAKeypair(sign.WithMLDSAParameters(params))
	require.NoError(t, err)
	return keypair
}

func trustedKeypair(t *testing.T, keypair sign.Keypair) root.TrustedMaterial {
	t.Helper()
	verifier, err := signature.LoadVerifier(keypair.GetPublicKey(), crypto.Hash(0))
	require.NoError(t, err)
	return root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(verifier, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)))
}

// readBack round-trips a bundle through JSON.
func readBack(t *testing.T, b *bundleV2.Bundle) *bundle.BundleV2 {
	t.Helper()
	written, err := bundle.NewBundleV2(b)
	require.NoError(t, err)
	bundleJSON, err := written.MarshalJSON()
	require.NoError(t, err)
	var read bundle.BundleV2
	require.NoError(t, read.UnmarshalJSON(bundleJSON))
	return &read
}

// withChangedPayload returns a copy of a DSSE bundle with a modified payload.
func withChangedPayload(t *testing.T, b *bundleV2.Bundle) *bundle.BundleV2 {
	t.Helper()
	changed := proto.Clone(b).(*bundleV2.Bundle)
	changed.Payload.Payload = append(changed.Payload.Payload, ' ')
	return readBack(t, changed)
}

func TestKeySignVerify(t *testing.T) {
	tsaURL := requireEnv(t, "PQC_TSA_URL")
	trustedRoot := pqcTrustedRoot(t, requireEnv(t, "PQC_FULCIO_URL"), tsaURL)
	tsa := sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{URL: tsaURL + "/api/v1/timestamp"})

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		for contentName, newContent := range signableContents(pqcArtifact) {
			for _, tc := range []struct {
				name   string
				tsas   []*sign.TimestampAuthority
				option verify.KeyVerifierOption
			}{
				{"timestamp", []*sign.TimestampAuthority{tsa}, verify.WithKeySignedTimestamps(1)},
				{"current time", nil, verify.WithKeyCurrentTime()},
				{"no timestamp", nil, verify.WithKeyNoObserverTimestamps()},
			} {
				t.Run(params.String()+" "+contentName+" "+tc.name, func(t *testing.T) {
					keypair := newPQCKeypair(t, params)
					trusted := root.TrustedMaterialCollection{trustedRoot, trustedKeypair(t, keypair)}
					b, err := sign.KeyBundle(newContent(), keypair, sign.KeyBundleOptions{
						TimestampAuthorities: tc.tsas,
						TrustedRoot:          trusted,
					})
					require.NoError(t, err)

					verifier, err := verify.NewKeyVerifier(trusted, tc.option)
					require.NoError(t, err)
					digest := sha256.Sum256(pqcArtifact)
					policy := verify.NewPolicy(verify.WithArtifactDigest("sha256", digest[:]), verify.WithKey())
					result, err := verifier.Verify(readBack(t, b), policy)
					require.NoError(t, err)
					assert.True(t, result.Verified)
					assert.Len(t, result.Timestamps, len(tc.tsas))
					assert.Equal(t, contentName == "dsse", result.Statement != nil)

					_, err = verifier.Verify(readBack(t, b), verify.NewPolicy(verify.WithArtifact(strings.NewReader("changed")), verify.WithKey()))
					assert.Error(t, err)
					if contentName == "dsse" {
						_, err = verifier.Verify(withChangedPayload(t, b), policy)
						assert.ErrorContains(t, err, "no matching trusted public key")
					}

					otherVerifier, err := verify.NewKeyVerifier(root.TrustedMaterialCollection{trustedRoot, trustedKeypair(t, newPQCKeypair(t, params))}, tc.option)
					require.NoError(t, err)
					_, err = otherVerifier.Verify(readBack(t, b), policy)
					assert.ErrorContains(t, err, "no matching trusted public key")
				})
			}
		}
	}
}

func TestPKISignVerify(t *testing.T) {
	fulcioURL := requireEnv(t, "PQC_FULCIO_URL")
	tsaURL := requireEnv(t, "PQC_TSA_URL")
	oidcURL := requireEnv(t, "PQC_OIDC_URL")
	trustedRoot := pqcTrustedRoot(t, fulcioURL, tsaURL)
	// Fulcio needs to be able to reach the token's issuer URL
	token, err := getOIDCToken(oidcURL + "/token?issuer=" + oidcURL)
	require.NoError(t, err)

	verifier, err := verify.NewPKIVerifier(trustedRoot)
	require.NoError(t, err)
	digest := sha256.Sum256(pqcArtifact)
	withArtifact := verify.WithArtifactDigest("sha256", digest[:])
	identityPolicy := func(issuer, san string) verify.PolicyOption {
		certID, err := verify.NewShortCertificateIdentity(issuer, "", san, "")
		require.NoError(t, err)
		return verify.WithCertificateIdentity(certID)
	}
	identity := identityPolicy(oidcURL, defaultCertID)

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		for contentName, newContent := range signableContents(pqcArtifact) {
			t.Run(params.String()+" "+contentName, func(t *testing.T) {
				b, err := sign.PKIBundle(newContent(), newPQCKeypair(t, params), sign.PKIBundleOptions{
					CertificateProvider:        sign.NewFulcio(&sign.FulcioOptions{BaseURL: fulcioURL}),
					CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: token},
					TimestampAuthorities: []*sign.TimestampAuthority{
						sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{URL: tsaURL + "/api/v1/timestamp"}),
					},
					TrustedRoot: trustedRoot,
				})
				require.NoError(t, err)

				result, err := verifier.Verify(readBack(t, b), verify.NewPolicy(withArtifact, identity))
				require.NoError(t, err)
				assert.True(t, result.Verified)
				assert.Len(t, result.Timestamps, 1)
				assert.Equal(t, contentName == "dsse", result.Statement != nil)
				assert.Equal(t, defaultCertID, result.Certificate.SubjectAlternativeName)
				assert.Equal(t, oidcURL, result.Certificate.Issuer)

				_, err = verifier.Verify(readBack(t, b), verify.NewPolicy(withArtifact, identityPolicy(oidcURL, "other@example.com")))
				assert.ErrorContains(t, err, "failed to verify certificate identity")
				_, err = verifier.Verify(readBack(t, b), verify.NewPolicy(withArtifact, identityPolicy("https://other.example.com", defaultCertID)))
				assert.ErrorContains(t, err, "failed to verify certificate identity")
				_, err = verifier.Verify(readBack(t, b), verify.NewPolicy(verify.WithArtifact(strings.NewReader("changed")), identity))
				assert.Error(t, err)
				if contentName == "dsse" {
					_, err = verifier.Verify(withChangedPayload(t, b), verify.NewPolicy(withArtifact, identity))
					assert.ErrorContains(t, err, "failed to verify signature")
				}
			})
		}
	}
}
