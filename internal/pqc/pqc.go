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

// Package pqc has helpers for signing and verifying v2 bundles with ML-DSA keys
// when there's no transparency log.
package pqc

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

const domainSeparator = "sigstore.dev/v1"

// SignedMessage returns the message to sign, given the SHA-256 digest of an
// artifact or DSSE pre-authentication encoding:
//
//	"sigstore.dev/v1" || 0x00 || SHA256(digest)
func SignedMessage(digest [sha256.Size]byte) []byte {
	digestHash := sha256.Sum256(digest[:])
	message := make([]byte, 0, len(domainSeparator)+1+sha256.Size)
	message = append(message, domainSeparator...)
	message = append(message, 0x00)
	return append(message, digestHash[:]...)
}

// ValidatePublicKey checks that pub is a valid ML-DSA public key and returns it.
func ValidatePublicKey(pub crypto.PublicKey) (*mldsa.PublicKey, error) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T, must be an ML-DSA public key", pub)
	}
	if _, err := cryptoutils.ValidateMLDSAPublicKey(key); err != nil {
		return nil, err
	}
	return key, nil
}

// VerifySignature verifies an ML-DSA signature over message with an empty
// context string.
func VerifySignature(pub crypto.PublicKey, message, signature []byte) error {
	key, err := ValidatePublicKey(pub)
	if err != nil {
		return err
	}
	if size := key.Parameters().SignatureSize(); len(signature) != size {
		return fmt.Errorf("invalid %s signature length: expected %d bytes, got %d", key.Parameters(), size, len(signature))
	}
	if err := mldsa.Verify(key, message, signature, nil); err != nil {
		return errors.New("invalid ML-DSA signature")
	}
	return nil
}
