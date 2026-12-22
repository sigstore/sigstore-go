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

package tlog

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/stretchr/testify/require"
)

func TestNewTlogEntryNil(t *testing.T) {
	entry, err := NewTlogEntry(nil)
	require.Nil(t, entry)
	require.ErrorIs(t, err, ErrNilValue)
}

func TestNewEntryNilInclusionProofFields(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pubB64 := base64.StdEncoding.EncodeToString(pubPEM)

	digest := sha256.Sum256([]byte("payload"))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	body := []byte(fmt.Sprintf(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256","value":"%s"}},"signature":{"content":"%s","publicKey":{"content":"%s"}}}}`, hex.EncodeToString(digest[:]), sigB64, pubB64))
	rootHash := "0000000000000000000000000000000000000000000000000000000000000000"
	treeSize := int64(1)
	checkpoint := "origin\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"

	cases := []struct {
		name  string
		proof *models.InclusionProof
	}{
		{
			name:  "nil_root_hash",
			proof: &models.InclusionProof{TreeSize: &treeSize, Checkpoint: &checkpoint},
		},
		{
			name:  "nil_tree_size",
			proof: &models.InclusionProof{RootHash: &rootHash, Checkpoint: &checkpoint},
		},
		{
			name:  "nil_checkpoint",
			proof: &models.InclusionProof{RootHash: &rootHash, TreeSize: &treeSize},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := NewEntry(body, 0, 0, nil, nil, tc.proof)
			require.Nil(t, entry)
			require.ErrorIs(t, err, ErrNilValue)
		})
	}
}
