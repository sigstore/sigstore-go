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

package bundle

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	rekorv1 "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord"
	"github.com/sigstore/sigstore-go/internal/limits"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func Test_getBundleVersion(t *testing.T) {
	tests := []struct {
		mediaType string
		want      string
		wantErr   bool
	}{
		{
			mediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
			want:      "v0.1",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle+json;version=0.2",
			want:      "v0.2",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
			want:      "v0.3",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
			want:      "v0.3",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle.v0.3.1+json",
			want:      "v0.3.1",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle.v0.4+json",
			want:      "v0.4",
			wantErr:   false,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle+json",
			want:      "",
			wantErr:   true,
		},
		{
			mediaType: "garbage",
			want:      "",
			wantErr:   true,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle.vgarbage+json",
			want:      "",
			wantErr:   true,
		},
		{
			mediaType: "application/vnd.dev.sigstore.bundle.v0.3.1.1.1.1+json",
			want:      "",
			wantErr:   true,
		},
		{
			mediaType: "",
			want:      "",
			wantErr:   true,
		},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("mediatype:%s", tt.mediaType), func(t *testing.T) {
			got, err := getBundleVersion(tt.mediaType)
			if (err != nil) != tt.wantErr {
				t.Errorf("getBundleVersion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("getBundleVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMinVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		mediaType       string
		expectedVersion string
		ret             bool
	}{
		{"old-format", "application/vnd.dev.sigstore.bundle+json;version=0.1", "v0.1", true},
		{"old-format-unexpected", "application/vnd.dev.sigstore.bundle+json;version=0.1", "v0.2", false},
		{"old-format-without-v", "application/vnd.dev.sigstore.bundle+json;version=0.1", "0.1", true},
		{"new-format", "application/vnd.dev.sigstore.bundle.v0.3+json", "v0.1", true},
		{"new-format-exact", "application/vnd.dev.sigstore.bundle.v0.3+json", "v0.3", true},
		{"new-format-unexpected", "application/vnd.dev.sigstore.bundle.v0.2+json", "v0.3", false},
		{"new-format-without-v", "application/vnd.dev.sigstore.bundle.v0.3+json", "0.3", true},
		{"new-format-without-v-unexpected", "application/vnd.dev.sigstore.bundle.v0.2+json", "0.3", false},
		{"blank", "", "", false},
		{"invalid", "garbage", "v0.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := &Bundle{Bundle: &protobundle.Bundle{
				MediaType: tc.mediaType,
			}}
			ret := b.MinVersion(tc.expectedVersion)
			if tc.ret != ret {
				t.Fatalf("expected %v, got %v", tc.ret, ret)
			}
		})
	}
}

func TestMediaTypeString(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		ver      string
		expected string
		mustErr  bool
	}{
		{"normal-semver", "v0.3", "application/vnd.dev.sigstore.bundle.v0.3+json", false},
		{"old-semver1", "v0.1", "application/vnd.dev.sigstore.bundle+json;version=0.1", false},
		{"old-semver2", "v0.2", "application/vnd.dev.sigstore.bundle+json;version=0.2", false},
		{"blank", "", "", true},
		{"invalid", "garbage", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := MediaTypeString(tc.ver)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expected, res)
		})
	}
}

func Test_validate(t *testing.T) {
	t.Parallel()
	// From https://rekor.sigstore.dev/api/v1/log/entries?logIndex=23424534
	tlogBody := map[string]any{
		"kind":       "hashedrekord",
		"apiVersion": "0.0.1",
		"spec": map[string]any{
			"signature": map[string]any{
				"content": "MEQCIFrwIdVX8n5RM+Fy9fgCmaBc20jmksfL0XL08y1zx3XpAiB95HkXz37kTUzdykwuNStwCc5B9NKHtioD+3GYMuWU/w==",
				"publicKey": map[string]any{
					"content": "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFNHlQQ080MStjeGxEdENBUndTNDNvQU1YVWs3NApyWGZ5eGhKSldJZ05KbTUyTlppZllHaDNnYzNaakJVOVJhRXJLb0NidGVxdW1IWU9CSnN6RmNIUGFBPT0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==",
				},
			},
			"data": map[string]any{
				"hash": map[string]any{
					"algorithm": "sha256",
					"value":     "0c0f699f002f4de2ab43b04a0c930ceb57be35d2c81b31648d88b021713e9477",
				},
			},
		},
	}
	canonicalTlogBody, err := json.Marshal(tlogBody)
	require.NoError(t, err)
	tests := []struct {
		name    string
		pb      Bundle
		wantErr bool
	}{
		{
			name: "invalid media type",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "",
				},
			},
			wantErr: true,
		},
		{
			name: "version too low",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle.v0.0.1+json",
				},
			},
			wantErr: true,
		},
		{
			name: "version too high",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.4",
				},
			},
			wantErr: true,
		},
		{
			name: "no verification material",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
				},
			},
			wantErr: true,
		},
		{
			name: "v0.1 with no inclusion promise",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.1 with inclusion promise",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionPromise: &rekorv1.InclusionPromise{
									SignedEntryTimestamp: []byte("1"),
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
		},
		{
			name: "v0.1 with inclusion promise & proof without checkpoint",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex: 42,
									RootHash: []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
								},
								InclusionPromise: &rekorv1.InclusionPromise{
									SignedEntryTimestamp: []byte("1"),
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.1 with inclusion proof & promise",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex:   42,
									RootHash:   []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
									Checkpoint: &rekorv1.Checkpoint{Envelope: "checkpoint"},
								},
								InclusionPromise: &rekorv1.InclusionPromise{
									SignedEntryTimestamp: []byte("1"),
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
		},
		{
			name: "v0.2 with no inclusion proof",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.2",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.2 with inclusion proof without checkpoint",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.2",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex: 42,
									RootHash: []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.2 with inclusion proof with empty checkpoint",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.2",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex:   42,
									RootHash:   []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
									Checkpoint: &rekorv1.Checkpoint{},
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.2 with inclusion proof",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.2",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex:   42,
									RootHash:   []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
									Checkpoint: &rekorv1.Checkpoint{Envelope: "checkpoint"},
								},
							},
						},
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
		},
		{
			name: "v0.3 with x.509 certificate chain",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex:   42,
									RootHash:   []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
									Checkpoint: &rekorv1.Checkpoint{Envelope: "checkpoint"},
								},
							},
						},
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			wantErr: true,
		},
		{
			name: "v0.3 without x.509 certificate chain",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
					VerificationMaterial: &protobundle.VerificationMaterial{
						TlogEntries: []*rekorv1.TransparencyLogEntry{
							{
								LogIndex: 42,
								LogId: &protocommon.LogId{
									KeyId: []byte("deadbeef"),
								},
								KindVersion: &rekorv1.KindVersion{
									Kind:    "hashedrekord",
									Version: "0.0.1",
								},
								IntegratedTime:    1,
								CanonicalizedBody: canonicalTlogBody,
								InclusionProof: &rekorv1.InclusionProof{
									LogIndex:   42,
									RootHash:   []byte("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"),
									Checkpoint: &rekorv1.Checkpoint{Envelope: "checkpoint"},
								},
							},
						},
						Content: &protobundle.VerificationMaterial_Certificate{
							Certificate: &protocommon.X509Certificate{},
						},
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.pb.validate()
			if (got != nil) != tt.wantErr {
				t.Errorf("validate() error = %v, wantErr = %v", got, tt.wantErr)
			}
		})
	}
}

func TestVerificationContent(t *testing.T) {
	t.Parallel()
	caCert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
	}
	leafCert := &x509.Certificate{
		SerialNumber: big.NewInt(2),
	}
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	caDer, err := x509.CreateCertificate(rand.Reader, caCert, caCert, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	leafDer, err := x509.CreateCertificate(rand.Reader, leafCert, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	tests := []struct {
		name            string
		pb              Bundle
		wantCertificate bool
		wantPublicKey   bool
		wantErr         bool
	}{
		{
			name: "no verification material",
			pb: Bundle{
				Bundle: &protobundle.Bundle{},
			},
			wantErr: true,
		},
		{
			name: "certificate chain with zero certs",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate chain with self-signed cert",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{
								Certificates: []*protocommon.X509Certificate{
									{
										RawBytes: caDer,
									},
								},
							},
						},
					},
				},
			},
			wantCertificate: true,
		},
		{
			name: "certificate chain",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{
								Certificates: []*protocommon.X509Certificate{
									{
										RawBytes: leafDer,
									},
									{
										RawBytes: caDer,
									},
								},
							},
						},
					},
				},
			},
			wantCertificate: true,
		},
		{
			name: "certificate chain with invalid cert",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{
								Certificates: []*protocommon.X509Certificate{
									{
										RawBytes: []byte("hello"),
									},
								},
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate chain with nil bytes",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{
								Certificates: []*protocommon.X509Certificate{
									{
										RawBytes: nil,
									},
								},
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate chain with nil cert",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: &protocommon.X509CertificateChain{
								Certificates: nil,
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate chain with nil chain",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_X509CertificateChain{
							X509CertificateChain: nil,
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_Certificate{
							Certificate: &protocommon.X509Certificate{
								RawBytes: leafDer,
							},
						},
					},
				},
			},
			wantCertificate: true,
		},
		{
			name: "invalid certificate",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_Certificate{
							Certificate: &protocommon.X509Certificate{
								RawBytes: []byte("hello"),
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "certificate with nil bytes",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_Certificate{
							Certificate: &protocommon.X509Certificate{
								RawBytes: nil,
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "empty certificate",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_Certificate{
							Certificate: &protocommon.X509Certificate{
								RawBytes: nil,
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "public key",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
					},
				},
			},
			wantPublicKey: true,
		},
		{
			name: "nil public key",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: nil,
						},
					},
				},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotErr := tt.pb.VerificationContent()
			if tt.wantErr {
				require.Error(t, gotErr)
				return
			}
			require.NoError(t, gotErr)
			if tt.wantCertificate {
				require.NotNil(t, got.Certificate())
				return
			}
			if tt.wantPublicKey {
				k := got.PublicKey()
				require.NotNil(t, k)
				return
			}
		})
	}
}

func TestSignatureContent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		pb            Bundle
		wantEnvelope  bool
		wantSignature bool
		wantErr       bool
	}{
		{
			name: "dsse envelope",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_DsseEnvelope{
						DsseEnvelope: &protodsse.Envelope{
							Payload:    []byte{},
							Signatures: []*protodsse.Signature{{Sig: []byte{}, Keyid: ""}},
						},
					},
				},
			},
			wantEnvelope: true,
		},
		{
			name: "dsse envelope with nil signature",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_DsseEnvelope{
						DsseEnvelope: &protodsse.Envelope{
							Payload:    []byte{},
							Signatures: []*protodsse.Signature{nil},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "dsse envelope with nil payload",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_DsseEnvelope{
						DsseEnvelope: &protodsse.Envelope{
							Payload:    nil,
							Signatures: []*protodsse.Signature{{Sig: []byte{}, Keyid: ""}},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "message signature",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_MessageSignature{
						MessageSignature: &protocommon.MessageSignature{
							MessageDigest: &protocommon.HashOutput{},
						},
					},
				},
			},
			wantSignature: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotErr := tt.pb.SignatureContent()
			if tt.wantErr {
				require.Error(t, gotErr)
				return
			}
			require.NoError(t, gotErr)
			if tt.wantEnvelope {
				require.NotNil(t, got.EnvelopeContent())
				return
			}
			if tt.wantSignature {
				require.NotNil(t, got.MessageSignatureContent())
				return
			}
		})
	}
}

func TestEnvelope(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		pb      Bundle
		wantErr bool
	}{
		{
			name: "dsse envelope",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_DsseEnvelope{
						DsseEnvelope: &protodsse.Envelope{
							Payload:    []byte{},
							Signatures: []*protodsse.Signature{{Sig: []byte{}, Keyid: ""}},
						},
					},
				},
			},
		},
		{
			name: "message signature",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					Content: &protobundle.Bundle_MessageSignature{
						MessageSignature: &protocommon.MessageSignature{
							MessageDigest: &protocommon.HashOutput{},
						},
					},
				},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, gotErr := tt.pb.Envelope()
			if tt.wantErr {
				require.Error(t, gotErr)
				return
			}
			require.NoError(t, gotErr)
		})
	}
}

func TestTimestamps(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		pb             Bundle
		wantTimestamps [][]byte
		wantErr        bool
	}{
		{
			name:    "missing verification material",
			pb:      Bundle{Bundle: &protobundle.Bundle{}},
			wantErr: true,
		},
		{
			name: "empty timestamp data",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{},
				},
			},
			wantTimestamps: make([][]byte, 0),
		},
		{
			name: "one timestamp",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						TimestampVerificationData: &protobundle.TimestampVerificationData{
							Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{
								{
									SignedTimestamp: []byte("sometime yesterday"),
								},
							},
						},
					},
				},
			},
			wantTimestamps: [][]byte{
				[]byte("sometime yesterday"),
			},
		},
		{
			name: "multiple timestamps",
			pb: Bundle{
				Bundle: &protobundle.Bundle{
					VerificationMaterial: &protobundle.VerificationMaterial{
						TimestampVerificationData: &protobundle.TimestampVerificationData{
							Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{
								{
									SignedTimestamp: []byte("sometime yesterday"),
								},
								{
									SignedTimestamp: []byte("last week"),
								},
							},
						},
					},
				},
			},
			wantTimestamps: [][]byte{
				[]byte("sometime yesterday"),
				[]byte("last week"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotErr := tt.pb.Timestamps()
			if tt.wantErr {
				require.Error(t, gotErr)
				return
			}
			require.NoError(t, gotErr)
			require.Equal(t, tt.wantTimestamps, got)
		})
	}
}

func Test_BundleValidation(t *testing.T) {
	tests := []struct {
		name    string
		bundle  *Bundle
		errMsg  string
		wantErr bool
	}{
		{
			name: "Empty verification material",
			bundle: &Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: nil,
					},
					Content: &protobundle.Bundle_MessageSignature{},
				},
			},
			errMsg:  "invalid bundle: validation error: missing verification material",
			wantErr: true,
		},
		{
			name: "No bundle content",
			bundle: &Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
					Content:   nil,
				},
			},
			errMsg:  "invalid bundle: validation error: missing bundle content",
			wantErr: true,
		},
		{
			name: "Nil verification material",
			bundle: &Bundle{
				Bundle: &protobundle.Bundle{
					MediaType:            "application/vnd.dev.sigstore.bundle+json;version=0.3",
					Content:              &protobundle.Bundle_MessageSignature{},
					VerificationMaterial: nil,
				},
			},
			errMsg:  "invalid bundle: validation error: missing verification material",
			wantErr: true,
		},
		{
			name: "Valid protobuf bundle",
			bundle: &Bundle{
				Bundle: &protobundle.Bundle{
					MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
					Content:   &protobundle.Bundle_DsseEnvelope{},
					VerificationMaterial: &protobundle.VerificationMaterial{
						Content: &protobundle.VerificationMaterial_PublicKey{
							PublicKey: &protocommon.PublicKeyIdentifier{},
						},
						TimestampVerificationData: &protobundle.TimestampVerificationData{},
					},
				},
			},
			errMsg:  "",
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("name:%s", tt.name), func(t *testing.T) {
			err := tt.bundle.validate()
			if (err != nil) != tt.wantErr || (err != nil && tt.errMsg != err.Error()) {
				t.Errorf("Protobuf.Bundle() error = %v, wantErr %v", err, tt.errMsg)
				return
			}
		})
	}
}

func TestTlogEntriesCountCap(t *testing.T) {
	overLimit := limits.MaxAllowedTlogEntries + 1
	entries := make([]*rekorv1.TransparencyLogEntry, 0, overLimit)
	for range overLimit {
		entries = append(entries, &rekorv1.TransparencyLogEntry{})
	}

	b := &Bundle{
		Bundle: &protobundle.Bundle{
			MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
			VerificationMaterial: &protobundle.VerificationMaterial{
				TlogEntries: entries,
			},
		},
	}

	got, err := b.TlogEntries()
	require.Error(t, err)
	require.Nil(t, got)
	require.Contains(t, err.Error(), "too many tlog entries")
	require.Contains(t, err.Error(), fmt.Sprintf("%d", overLimit))
	require.Contains(t, err.Error(), fmt.Sprintf("%d", limits.MaxAllowedTlogEntries))
}

func TestTlogEntriesCountAtCap(t *testing.T) {
	entries := make([]*rekorv1.TransparencyLogEntry, 0, limits.MaxAllowedTlogEntries)
	for range limits.MaxAllowedTlogEntries {
		entries = append(entries, &rekorv1.TransparencyLogEntry{})
	}

	b := &Bundle{
		Bundle: &protobundle.Bundle{
			MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
			VerificationMaterial: &protobundle.VerificationMaterial{
				TlogEntries: entries,
			},
		},
	}

	_, err := b.TlogEntries()
	if err != nil {
		require.NotContains(t, err.Error(), "too many tlog entries")
	}
}

func TestNewBundleWithAllowCertificateChain(t *testing.T) {
	t.Parallel()

	v03BundleWithCertChain := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_X509CertificateChain{
				X509CertificateChain: &protocommon.X509CertificateChain{},
			},
		},
		Content: &protobundle.Bundle_MessageSignature{},
	}

	for _, tc := range []struct {
		name    string
		opts    []Option
		wantErr bool
	}{
		{"v0.3 with cert chain without option", nil, true},
		{"v0.3 with cert chain with AllowCertificateChain", []Option{AllowCertificateChain()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bundle, err := NewBundle(v03BundleWithCertChain, tc.opts...)
			if tc.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "verification material cannot be X.509 certificate chain")
			} else {
				require.NoError(t, err)
				require.NotNil(t, bundle)
			}
		})
	}
}

func TestVerificationContentIntermediates(t *testing.T) {
	t.Parallel()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	intermediateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	subordinateIntermediateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rootCert := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intermediateCert := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	subordinateIntermediateCert := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	leafCert := &x509.Certificate{SerialNumber: big.NewInt(4)}

	rootDer, err := x509.CreateCertificate(rand.Reader, rootCert, rootCert, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	intermediateDer, err := x509.CreateCertificate(rand.Reader, intermediateCert, rootCert, &intermediateKey.PublicKey, rootKey)
	require.NoError(t, err)
	subordinateIntermediateDer, err := x509.CreateCertificate(rand.Reader, subordinateIntermediateCert, intermediateCert, &subordinateIntermediateKey.PublicKey, intermediateKey)
	require.NoError(t, err)
	leafDer, err := x509.CreateCertificate(rand.Reader, leafCert, subordinateIntermediateCert, &leafKey.PublicKey, subordinateIntermediateKey)
	require.NoError(t, err)

	tests := []struct {
		name                  string
		bundle                Bundle
		allowCertificateChain bool
		wantSerials           []*big.Int
		wantErr               bool
		wantErrContains       string
	}{
		{
			name: "single certificate verification material",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_Certificate{
						Certificate: &protocommon.X509Certificate{RawBytes: leafDer},
					},
				},
			}},
			allowCertificateChain: true,
			wantSerials:           nil,
		},
		{
			name: "certificate chain with leaf only",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &protocommon.X509CertificateChain{
							Certificates: []*protocommon.X509Certificate{
								{RawBytes: leafDer},
							},
						},
					},
				},
			}},
			allowCertificateChain: true,
			wantSerials:           nil,
		},
		{
			name: "certificate chain with leaf and intermediate",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &protocommon.X509CertificateChain{
							Certificates: []*protocommon.X509Certificate{
								{RawBytes: leafDer},
								{RawBytes: subordinateIntermediateDer},
							},
						},
					},
				},
			}},
			allowCertificateChain: true,
			wantSerials:           []*big.Int{subordinateIntermediateCert.SerialNumber},
		},
		{
			name: "certificate chain with leaf and multiple intermediates",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &protocommon.X509CertificateChain{
							Certificates: []*protocommon.X509Certificate{
								{RawBytes: leafDer},
								{RawBytes: subordinateIntermediateDer},
								{RawBytes: intermediateDer},
							},
						},
					},
				},
			}},
			allowCertificateChain: true,
			wantSerials:           []*big.Int{subordinateIntermediateCert.SerialNumber, intermediateCert.SerialNumber},
		},
		{
			name: "certificate chain with intermediate but certificate chain option disabled",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &protocommon.X509CertificateChain{
							Certificates: []*protocommon.X509Certificate{
								{RawBytes: leafDer},
								{RawBytes: subordinateIntermediateDer},
							},
						},
					},
				},
			}},
			allowCertificateChain: false,
			wantSerials:           nil,
		},
		{
			name: "certificate chain with leaf, intermediate, and self-signed root is rejected",
			bundle: Bundle{Bundle: &protobundle.Bundle{
				MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
				VerificationMaterial: &protobundle.VerificationMaterial{
					Content: &protobundle.VerificationMaterial_X509CertificateChain{
						X509CertificateChain: &protocommon.X509CertificateChain{
							Certificates: []*protocommon.X509Certificate{
								{RawBytes: leafDer},
								{RawBytes: subordinateIntermediateDer},
								{RawBytes: rootDer},
							},
						},
					},
				},
			}},
			allowCertificateChain: true,
			wantErr:               true,
			wantErrContains:       "self-signed certificate found in certificate chain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.bundle.allowCertificateChain = tt.allowCertificateChain
			vc, err := tt.bundle.VerificationContent()
			if tt.wantErr {
				require.Error(t, err)
				if tt.wantErrContains != "" {
					require.ErrorContains(t, err, tt.wantErrContains)
				}
				return
			}
			require.NoError(t, err)
			got := vc.Intermediates()
			require.Len(t, got, len(tt.wantSerials))
			for i, cert := range got {
				require.True(t, cert.IsCA)
				require.Equal(t, tt.wantSerials[i], cert.SerialNumber)
			}
		})
	}
}

func TestVerificationContentIntermediatesParseError(t *testing.T) {
	t.Parallel()
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &leafKey.PublicKey, leafKey)
	require.NoError(t, err)

	bundle := Bundle{
		Bundle: &protobundle.Bundle{
			VerificationMaterial: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_X509CertificateChain{
					X509CertificateChain: &protocommon.X509CertificateChain{
						Certificates: []*protocommon.X509Certificate{
							{RawBytes: leafDer},
							{RawBytes: []byte("not a certificate")},
						},
					},
				},
			},
		},
		allowCertificateChain: true,
	}
	_, err = bundle.VerificationContent()
	require.Error(t, err)
	require.ErrorIs(t, err, ErrValidation)
}

const legacyCosignBundleJSON = `{"base64Signature":"MEUCIQ==","cert":"LS0tLS1CRUdJTg==",` +
	`"rekorBundle":{"SignedEntryTimestamp":"MEUCIQ==","Payload":{"body":"e30=","integratedTime":1,"logIndex":1,"logID":"00"}}}`

func TestUnmarshalJSONUnsupportedBundleFormat(t *testing.T) {
	t.Parallel()
	sigstoreBundle, err := os.ReadFile(filepath.Join("..", "testing", "data", "bundles", "othername.sigstore.json"))
	require.NoError(t, err)
	strayField := strings.Replace(string(sigstoreBundle), "{", `{"base64Signature":"MEUCIQ==",`, 1)

	for _, tc := range []struct {
		name        string
		data        string
		unsupported bool
	}{
		{name: "legacy cosign bundle", data: legacyCosignBundleJSON, unsupported: true},
		{name: "legacy cosign bundle with only a signature", data: `{"base64Signature":"MEUCIQ=="}`, unsupported: true},
		{name: "cosign v1.5 bundle with a TUF timestamp", data: `{"base64Signature":"MEUCIQ==","timestamp":{"signatures":[],"signed":{}}}`, unsupported: true},
		{name: "unknown field", data: `{"foo":"bar"}`, unsupported: true},
		{name: "empty media type and an unknown field", data: `{"mediaType":"","foo":"bar"}`, unsupported: true},
		{name: "other media type and an unknown field", data: `{"mediaType":"application/vnd.oci.image.manifest.v1+json","foo":"bar"}`, unsupported: true},
		{name: "null media type and an unknown field", data: `{"mediaType":null,"foo":"bar"}`, unsupported: true},
		{name: "Sigstore bundle with an unknown field", data: strayField},
		{name: "v2.0 bundle", data: `{"mediaType":"application/vnd.dev.sigstore.bundle.v2.0+json","verificationMaterial":{"transparencyLogProof":{"proof":"cHJvb2Y="}}}`},
		{name: "future bundle version with a new field", data: `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.4+json","newField":true}`},
		{name: "media type repeated after an unknown field", data: `{"foo":"bar","mediaType":"","mediaType":""}`},
		{name: "proto field name after an unknown field", data: `{"foo":"bar","media_type":"application/vnd.dev.sigstore.bundle.v0.3+json"}`},
		{name: "media type given twice", data: `{"mediaType":"","media_type":"","foo":"bar"}`},
		{name: "non-string media type", data: `{"mediaType":1,"foo":"bar"}`},
		{name: "malformed known field", data: `{"verificationMaterial":"x","foo":"bar"}`},
		{name: "trailing data", data: `{"foo":"bar"} {}`},
		{name: "JSON array", data: `[]`},
		{name: "JSON null", data: `null`},
		{name: "empty input", data: ``},
		{name: "not JSON", data: `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The error protojson returns on its own.
			parseErr := protojson.Unmarshal([]byte(tc.data), new(protobundle.Bundle))

			var b Bundle
			err := b.UnmarshalJSON([]byte(tc.data))
			require.Error(t, err)
			if !tc.unsupported {
				require.Error(t, parseErr)
				require.NotErrorIs(t, err, ErrValidation)
				require.Equal(t, parseErr.Error(), err.Error())
				return
			}
			require.Error(t, parseErr)
			require.ErrorIs(t, err, ErrUnsupportedBundleFormat)
			require.ErrorIs(t, err, proto.Error)
			// protojson varies the spacing in its messages on purpose, so
			// compare its message with itself rather than with a literal.
			require.Equal(t, ErrUnsupportedBundleFormat.Error()+": "+parseErr.Error(), err.Error())
		})
	}

	t.Run("Sigstore bundle loads", func(t *testing.T) {
		t.Parallel()
		var b Bundle
		require.NoError(t, b.UnmarshalJSON(sigstoreBundle))
	})

	t.Run("LoadJSONFromPath", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "legacy.bundle.json")
		require.NoError(t, os.WriteFile(path, []byte(legacyCosignBundleJSON), 0o600))
		_, err := LoadJSONFromPath(path)
		require.ErrorIs(t, err, ErrUnsupportedBundleFormat)
	})
}
