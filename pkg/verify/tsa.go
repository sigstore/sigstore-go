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

package verify

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/sigstore/sigstore-go/internal/limits"
	"github.com/sigstore/sigstore-go/internal/pqc"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// VerifySignedTimestamp verifies that the given entity has been timestamped
// by a trusted timestamp authority and that the timestamp is valid.
func VerifySignedTimestamp(entity SignedEntity, trustedMaterial root.TrustedMaterial) ([]*root.Timestamp, []error, error) { //nolint:revive
	signedTimestamps, err := entity.Timestamps()
	if err != nil {
		return nil, nil, err
	}
	sigContent, err := entity.SignatureContent()
	if err != nil {
		return nil, nil, err
	}
	return verifySignedTimestamps(signedTimestamps, sigContent.Signature(), trustedMaterial.TimestampingAuthorities())
}

func verifySignedTimestamps(signedTimestamps [][]byte, signatureBytes []byte, timestampAuthorities []root.TimestampingAuthority) ([]*root.Timestamp, []error, error) {
	// limit the number of timestamps to prevent DoS
	if len(signedTimestamps) > limits.MaxAllowedTimestamps {
		return nil, nil, fmt.Errorf("too many signed timestamps: %d > %d", len(signedTimestamps), limits.MaxAllowedTimestamps)
	}

	verifiedTimestamps := []*root.Timestamp{}
	var verificationErrors []error
	for _, timestamp := range signedTimestamps {
		verifiedSignedTimestamp, err := verifySignedTimestamp(timestamp, signatureBytes, timestampAuthorities)
		if err != nil {
			verificationErrors = append(verificationErrors, err)
			continue
		}
		if isDuplicateTSA(verifiedTimestamps, verifiedSignedTimestamp) {
			verificationErrors = append(verificationErrors, fmt.Errorf("duplicate timestamps from the same authority, ignoring %s", verifiedSignedTimestamp.URI))
			continue
		}

		verifiedTimestamps = append(verifiedTimestamps, verifiedSignedTimestamp)
	}

	return verifiedTimestamps, verificationErrors, nil
}

// isDuplicateTSA checks if the given verified signed timestamp is a duplicate
// of any of the verified timestamps.
// This is used to prevent replay attacks and ensure a single compromised TSA
// cannot meet the threshold.
func isDuplicateTSA(verifiedTimestamps []*root.Timestamp, verifiedSignedTimestamp *root.Timestamp) bool {
	for _, ts := range verifiedTimestamps {
		if ts.URI == verifiedSignedTimestamp.URI {
			return true
		}
	}
	return false
}

// VerifySignedTimestamp verifies that the given entity has been timestamped
// by a trusted timestamp authority and that the timestamp is valid.
//
// The threshold parameter is the number of unique timestamps that must be
// verified.
func VerifySignedTimestampWithThreshold(entity SignedEntity, trustedMaterial root.TrustedMaterial, threshold int) ([]*root.Timestamp, error) { //nolint:revive
	verifiedTimestamps, verificationErrors, err := VerifySignedTimestamp(entity, trustedMaterial)
	if err != nil {
		return nil, err
	}
	return requireTimestampThreshold(verifiedTimestamps, verificationErrors, threshold)
}

func requireTimestampThreshold(verifiedTimestamps []*root.Timestamp, verificationErrors []error, threshold int) ([]*root.Timestamp, error) {
	if len(verifiedTimestamps) < threshold {
		return nil, fmt.Errorf("threshold not met for verified signed timestamps: %d < %d; error: %w", len(verifiedTimestamps), threshold, errors.Join(verificationErrors...))
	}
	return verifiedTimestamps, nil
}

func verifySignedTimestamp(signedTimestamp []byte, signatureBytes []byte, timestampAuthorities []root.TimestampingAuthority) (*root.Timestamp, error) {
	var errs []error

	// Iterate through TSA certificate authorities to find one that verifies
	for _, tsa := range timestampAuthorities {
		ts, err := tsa.Verify(signedTimestamp, signatureBytes)
		if err == nil {
			return ts, nil
		}
		errs = append(errs, err)
	}

	return nil, fmt.Errorf("unable to verify signed timestamps: %w", errors.Join(errs...))
}

// verifyMLDSASignedTimestamps verifies the entity's signed timestamps using only
// ML-DSA timestamp authorities. It returns an error if fewer than threshold
// timestamps are verified.
func verifyMLDSASignedTimestamps(entity SignedTimestampProvider, signatureBytes []byte, trustedMaterial root.TrustedMaterial, threshold int) ([]time.Time, error) {
	signedTimestamps, err := entity.Timestamps()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signed timestamps: %w", err)
	}
	timestampAuthorities := mldsaTimestampingAuthorities(trustedMaterial)
	if len(timestampAuthorities) == 0 {
		return nil, errors.New("no usable timestamping authorities: trusted material must contain the full certificate chain of a timestamping authority, " +
			"including its own certificate, and every certificate must use ML-DSA")
	}
	verifiedTimestamps, verificationErrors, err := verifySignedTimestamps(signedTimestamps, signatureBytes, timestampAuthorities)
	if err != nil {
		return nil, err
	}
	verifiedTimestamps, err = requireTimestampThreshold(verifiedTimestamps, verificationErrors, threshold)
	if err != nil {
		return nil, err
	}
	times := make([]time.Time, 0, len(verifiedTimestamps))
	for _, ts := range verifiedTimestamps {
		times = append(times, ts.Time)
	}
	return times, nil
}

// mldsaTimestampingAuthorities returns the trusted timestamp authorities that
// have an ML-DSA certificate chain. Authorities without a leaf certificate are
// skipped, because the leaf would then come from the timestamp and might not be
// ML-DSA.
func mldsaTimestampingAuthorities(trustedMaterial root.TrustedMaterial) []root.TimestampingAuthority {
	var authorities []root.TimestampingAuthority
	for _, authority := range trustedMaterial.TimestampingAuthorities() {
		if tsa, ok := authority.(*root.SigstoreTimestampingAuthority); ok {
			if tsa == nil || !isMLDSACertificate(tsa.Root) || !isMLDSACertificate(tsa.Leaf) || !allMLDSACertificates(tsa.Intermediates) {
				continue
			}
		}
		authorities = append(authorities, authority)
	}
	return authorities
}

func allMLDSACertificates(certs []*x509.Certificate) bool {
	for _, cert := range certs {
		if !isMLDSACertificate(cert) {
			return false
		}
	}
	return true
}

func isMLDSACertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	_, err := pqc.ValidatePublicKey(cert.PublicKey)
	return err == nil
}

// TODO: remove below deprecated functions before 2.0

// Deprecated: use VerifySignedTimestamp instead.
func VerifyTimestampAuthority(entity SignedEntity, trustedMaterial root.TrustedMaterial) ([]*root.Timestamp, []error, error) { //nolint:revive
	return VerifySignedTimestamp(entity, trustedMaterial)
}

// Deprecated: use VerifySignedTimestampWithThreshold instead.
func VerifyTimestampAuthorityWithThreshold(entity SignedEntity, trustedMaterial root.TrustedMaterial, threshold int) ([]*root.Timestamp, error) { //nolint:revive
	return VerifySignedTimestampWithThreshold(entity, trustedMaterial, threshold)
}
