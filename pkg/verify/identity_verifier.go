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

package verify

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	in_toto "github.com/in-toto/attestation/go/v1"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/internal/pqc"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/transparency-dev/formats/proof"
)

// IdentityVerificationResult holds the verified outputs of an IdentityVerifier,
// PKIVerifier, or KeyVerifier check.
type IdentityVerificationResult struct {
	Verified bool
	// Timestamps holds verified timestamps from the entity (e.g. checkpoint
	// signature timestamps for IdentityVerifier or RFC 3161 timestamps for
	// PKIVerifier/KeyVerifier).
	//
	// Note: For IdentityVerifier, witness cosignature verification is not yet
	// implemented, so Timestamps currently contains only the log's own
	// checkpoint signature timestamp.
	Timestamps       []time.Time
	Statement        *in_toto.Statement
	VerifiedIdentity *CertificateIdentity
	// Certificate is a summary of the signing certificate. Only set by PKIVerifier.
	Certificate *certificate.Summary
	// PublicKey is the trusted key that verified the signature. Only set by KeyVerifier.
	PublicKey crypto.PublicKey `json:"-"`
}

// IdentityVerifier verifies transparent signatures logged with an OIDC identity token
// or a public key credential.
//
// Note: Witness cosignature verification and witness policy enforcement are not
// yet implemented; IdentityVerifier currently verifies only the transparency
// log's own ML-DSA checkpoint signature.
type IdentityVerifier struct {
	trustedMaterial root.TrustedMaterial
}

// IdentityVerifierOption configures an IdentityVerifier.
type IdentityVerifierOption func(*IdentityVerifier) error

// NewIdentityVerifier creates a new IdentityVerifier backed by the provided TrustedMaterial.
func NewIdentityVerifier(trustedMaterial root.TrustedMaterial, options ...IdentityVerifierOption) (*IdentityVerifier, error) {
	if trustedMaterial == nil {
		return nil, errors.New("trustedMaterial must not be nil")
	}
	v := &IdentityVerifier{trustedMaterial: trustedMaterial}
	for _, opt := range options {
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Verify verifies a VerifiableEntity's transparency log inclusion proof, checkpoint,
// and either its public key signature or OIDC identity claims against the provided policy.
func (v *IdentityVerifier) Verify(entity VerifiableEntity, pb PolicyBuilder) (*IdentityVerificationResult, error) {
	if entity == nil {
		return nil, errors.New("entity must not be nil")
	}
	tlogProofPB, err := entity.TransparencyLogProof()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch transparency log proof: %w", err)
	}
	if tlogProofPB == nil || len(tlogProofPB.Proof) == 0 {
		return nil, errors.New("no transparency log proof found")
	}

	var tlogProof proof.TLogProof
	if err := tlogProof.Unmarshal(tlogProofPB.Proof); err != nil {
		return nil, fmt.Errorf("failed to unmarshal tlog proof: %w", err)
	}

	policy, err := pb.BuildConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build policy: %w", err)
	}

	artifactDigest, envelope, err := extractIdentityArtifactDigest(entity, policy)
	if err != nil {
		return nil, err
	}

	// Signature is nil when signing with an OIDC identity token.
	artifactSig, err := entity.Signature()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signature: %w", err)
	}

	parsedCheckpoint, allTimestamps, err := verifyIdentityCheckpoint(&tlogProof, v.trustedMaterial)
	if err != nil {
		return nil, err
	}
	if len(allTimestamps) == 0 {
		return nil, errors.New("no verified timestamps found in checkpoint")
	}

	extraClaims, err := parseExtraData(tlogProof.ExtraData)
	if err != nil {
		return nil, err
	}

	// Artifact double hash
	msgHash := sha256.Sum256(artifactDigest)

	var leafPrefix []byte
	var receiptDigest [sha256.Size]byte
	var verifiedIdentity *CertificateIdentity

	if len(artifactSig) > 0 {
		if policy.RequireIdentities() {
			return nil, errors.New("can't verify certificate identities: entity was signed with a public key")
		}

		receiptDigest = sha256.Sum256(artifactSig)

		contextBytes, contextHashes, err := computeContextClaimHashes(extraClaims)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(contextBytes, policy.context) {
			return nil, errors.New("context in tlog extra data does not match policy context")
		}

		leafPrefix, err = verifyPublicKeySignature(v.trustedMaterial, artifactSig, msgHash, contextHashes, allTimestamps)
		if err != nil {
			return nil, err
		}
	} else {
		// OIDC Credential
		if policy.RequireSigningKey() {
			return nil, errors.New("expected key signature, not OIDC identity")
		}
		if len(policy.context) > 0 {
			return nil, errors.New("can't verify context: entity was not signed with a public key")
		}

		contextHashes := computeOIDCClaimHashes(extraClaims)

		issuer, ok := extraClaims["issuer"]
		if !ok || issuer == "" {
			return nil, errors.New("missing issuer in tlog extra claims for OIDC credential")
		}
		identity, ok := extraClaims["identity"]
		if !ok || identity == "" {
			return nil, errors.New("missing identity in tlog extra claims for OIDC credential")
		}

		if policy.RequireIdentities() {
			if len(policy.certificateIdentities) == 0 {
				return nil, errors.New("can't verify identities: no identities provided in policy")
			}

			summary := summarizeExtraClaims(extraClaims)

			verifiedIdentity, err = policy.certificateIdentities.Verify(summary)
			if err != nil {
				return nil, fmt.Errorf("failed to verify identity against policy: %w", err)
			}
		}

		leafPrefix = computeIdentityLeafPrefix(identityReceiptTypeNull, []byte(issuer), msgHash, contextHashes)
		// NULL receipt (0x00): the receipt is the empty byte string "", so Hash(receipt) is SHA-256("").
		receiptDigest = sha256.Sum256(nil)
	}

	if err := verifyIdentityInclusionProof(&tlogProof, parsedCheckpoint, leafPrefix, receiptDigest); err != nil {
		return nil, err
	}

	var statement *in_toto.Statement
	if envelope != nil {
		statement, err = verifyDSSEEnvelopeStatement(envelope, policy)
		if err != nil {
			return nil, err
		}
	}

	return &IdentityVerificationResult{
		Verified:         true,
		Timestamps:       allTimestamps,
		Statement:        statement,
		VerifiedIdentity: verifiedIdentity,
	}, nil
}

// summarizeExtraClaims maps the logged OIDC claims in extraClaims into a
// certificate.Summary so CertificateIdentity policies can require identity and
// issuer along with any subset of optional extension claims.
func summarizeExtraClaims(extraClaims map[string]string) certificate.Summary {
	return certificate.Summary{
		SubjectAlternativeName:              extraClaims["identity"],
		Issuer:                              extraClaims["issuer"],
		BuildSignerURI:                      extraClaims["build-signer-uri"],
		BuildSignerDigest:                   extraClaims["build-signer-digest"],
		RunnerEnvironment:                   extraClaims["runner-environment"],
		SourceRepositoryURI:                 extraClaims["source-repository-uri"],
		SourceRepositoryDigest:              extraClaims["source-repository-digest"],
		SourceRepositoryRef:                 extraClaims["source-repository-ref"],
		SourceRepositoryIdentifier:          extraClaims["source-repository-identifier"],
		SourceRepositoryOwnerURI:            extraClaims["source-repository-owner-uri"],
		SourceRepositoryOwnerIdentifier:     extraClaims["source-repository-owner-identifier"],
		BuildConfigURI:                      extraClaims["build-config-uri"],
		BuildConfigDigest:                   extraClaims["build-config-digest"],
		BuildTrigger:                        extraClaims["build-trigger"],
		RunInvocationURI:                    extraClaims["run-invocation-uri"],
		SourceRepositoryVisibilityAtSigning: extraClaims["source-repository-visibility-at-signing"],
	}
}

// extractIdentityArtifactDigest extracts the 32-byte SHA-256 artifact digest
// (or DSSE PAE digest) and optional EnvelopeContent from a VerifiableEntity
// according to the provided PolicyConfig.
func extractIdentityArtifactDigest(entity VerifiableEntity, policy *PolicyConfig) ([]byte, EnvelopeContent, error) {
	if entity.HasEnvelope() {
		if policy.RequireArtifact() && !policy.verifyArtifacts && !policy.verifyArtifactDigests {
			return nil, nil, errors.New("no artifact or artifact digest provided")
		}

		envelope, err := entity.Envelope()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to fetch envelope: %w", err)
		}

		rawEnv := envelope.RawEnvelope()
		if rawEnv == nil {
			return nil, nil, errors.New("missing raw DSSE envelope")
		}
		payload, err := base64.StdEncoding.DecodeString(rawEnv.Payload)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode DSSE payload: %w", err)
		}
		pae := dsse.PAE(rawEnv.PayloadType, payload)
		h := sha256.Sum256(pae)
		return h[:], envelope, nil
	}

	if !policy.RequireArtifact() {
		return nil, nil, errors.New("an artifact or artifact digest must be provided")
	}

	switch {
	case policy.verifyArtifacts:
		if len(policy.artifacts) != 1 || policy.artifacts[0] == nil {
			return nil, nil, errors.New("exactly one artifact must be provided")
		}
		hasher := sha256.New()
		if _, err := io.Copy(hasher, policy.artifacts[0]); err != nil {
			return nil, nil, fmt.Errorf("failed to hash artifact: %w", err)
		}
		return hasher.Sum(nil), nil, nil
	case policy.verifyArtifactDigests:
		if len(policy.artifactDigests) != 1 {
			return nil, nil, errors.New("exactly one artifact digest must be provided")
		}
		if strings.ToLower(policy.artifactDigests[0].Algorithm) != "sha256" {
			return nil, nil, fmt.Errorf("artifact digest algorithm must be sha256, got %s", policy.artifactDigests[0].Algorithm)
		}
		if len(policy.artifactDigests[0].Digest) != sha256.Size {
			return nil, nil, fmt.Errorf("sha256 artifact digest must be %d bytes, got %d bytes", sha256.Size, len(policy.artifactDigests[0].Digest))
		}
		return policy.artifactDigests[0].Digest, nil, nil
	default:
		return nil, nil, errors.New("no artifact or artifact digest provided")
	}
}

func verifyDSSEEnvelopeStatement(envelope EnvelopeContent, policy *PolicyConfig) (*in_toto.Statement, error) {
	if policy.RequireArtifact() {
		switch {
		case policy.verifyArtifacts:
			if err := verifyStatementWithArtifacts(envelope, policy.artifacts); err != nil {
				return nil, err
			}
		case policy.verifyArtifactDigests:
			if err := verifyStatementWithArtifactDigests(envelope, policy.artifactDigests); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("no artifact or artifact digest provided")
		}
	}

	stmt, err := envelope.Statement()
	if err != nil {
		return nil, fmt.Errorf("failed to extract statement from envelope: %w", err)
	}
	return stmt, nil
}

// verifyPublicKeySignature verifies an artifact signature against the trusted
// ML-DSA-44 public keys in TrustedMaterial that are valid at all provided
// timestamps, returning the signed identity leaf prefix for inclusion verification.
func verifyPublicKeySignature(tm root.TrustedMaterial, artifactSig []byte, msgHash [sha256.Size]byte, contextHashes []byte, timestamps []time.Time) ([]byte, error) {
	if len(artifactSig) != mldsa.MLDSA44().SignatureSize() {
		return nil, fmt.Errorf("invalid ML-DSA-44 signature length: expected %d bytes, got %d", mldsa.MLDSA44().SignatureSize(), len(artifactSig))
	}
	for _, verifier := range tm.PublicKeyVerifiers() {
		if verifier == nil {
			continue
		}
		validAtAll := true
		for _, ts := range timestamps {
			if !verifier.ValidAtTime(ts) {
				validAtAll = false
				break
			}
		}
		if !validAtAll {
			continue
		}

		pubKey, err := verifier.PublicKey()
		if err != nil {
			continue
		}
		mldsaKey, ok := pubKey.(*mldsa.PublicKey)
		if !ok {
			continue
		}
		params, err := cryptoutils.ValidateMLDSAPublicKey(mldsaKey)
		if err != nil || params != mldsa.MLDSA44() {
			continue
		}

		leafPrefix := computeIdentityLeafPrefix(identityReceiptTypeMLDSA44, mldsaKey.Bytes(), msgHash, contextHashes)
		payload := computeIdentitySignaturePayload(leafPrefix)

		if err := verifier.VerifySignature(bytes.NewReader(artifactSig), bytes.NewReader(payload)); err != nil {
			continue
		}

		return leafPrefix, nil
	}

	return nil, errors.New("artifact signature verification failed: no matching trusted public key")
}

// PKIVerifier verifies PKI-based signatures backed by a certificate authority and
// RFC 3161 timestamp authority without a transparency log.
//
// Every certificate in the signing certificate's chain must be ML-DSA, and must
// be valid at every verified timestamp, including any above the threshold.
//
// Timestamp authorities are ignored if the trusted material doesn't have their
// leaf certificate, or has a certificate for them that isn't ML-DSA. This is only
// checked for root.SigstoreTimestampingAuthority. Custom implementations of
// root.TimestampingAuthority need to check this themselves.
//
// SCTs aren't checked, because Fulcio doesn't upload ML-DSA certificates to a CT
// log.
type PKIVerifier struct {
	trustedMaterial          root.TrustedMaterial
	signedTimestampThreshold int
}

// PKIVerifierOption configures a PKIVerifier.
type PKIVerifierOption func(*PKIVerifier) error

// WithPKISignedTimestamps configures PKIVerifier to require RFC 3161 signed
// timestamps from at least threshold different timestamp authorities. Defaults to
// 1 if not specified.
func WithPKISignedTimestamps(threshold int) PKIVerifierOption {
	return func(v *PKIVerifier) error {
		if threshold < 1 {
			return errors.New("signed timestamp threshold must be at least 1")
		}
		v.signedTimestampThreshold = threshold
		return nil
	}
}

// NewPKIVerifier creates a new PKIVerifier backed by the provided TrustedMaterial.
func NewPKIVerifier(trustedMaterial root.TrustedMaterial, options ...PKIVerifierOption) (*PKIVerifier, error) {
	if trustedMaterial == nil {
		return nil, errors.New("trustedMaterial must not be nil")
	}
	v := &PKIVerifier{
		trustedMaterial:          trustedMaterial,
		signedTimestampThreshold: 1,
	}
	for _, opt := range options {
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Verify verifies a PKI-signed VerifiableEntity against the provided policy.
//
// The policy must include WithCertificateIdentity or WithoutIdentitiesUnsafe.
// WithCertificateIdentity requires Fulcio's issuer extension. If your private CA
// doesn't set it, use WithoutIdentitiesUnsafe and check Certificate in the
// result yourself.
func (v *PKIVerifier) Verify(entity VerifiableEntity, pb PolicyBuilder) (*IdentityVerificationResult, error) {
	if entity == nil {
		return nil, errors.New("entity must not be nil")
	}
	if !entity.HasCertificate() {
		return nil, errors.New("entity was not signed with a certificate")
	}

	policy, err := pb.BuildConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build policy: %w", err)
	}
	if policy.RequireSigningKey() {
		return nil, errors.New("expected key signature, not certificate")
	}

	artifactDigest, envelope, err := extractIdentityArtifactDigest(entity, policy)
	if err != nil {
		return nil, err
	}
	signature, err := entity.Signature()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signature: %w", err)
	}
	leafCert, intermediates, err := entity.Certificate()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch certificate: %w", err)
	}
	if !isMLDSACertificate(leafCert) {
		return nil, errors.New("signing certificate must have an ML-DSA public key")
	}
	if len(leafCert.EmailAddresses) == 0 && len(leafCert.URIs) == 0 {
		return nil, errors.New("signing certificate must have an email or URI subject alternative name")
	}
	if err := pqc.ValidateCodeSigningCertificate(leafCert); err != nil {
		return nil, err
	}

	timestamps, err := verifyMLDSASignedTimestamps(entity, signature, v.trustedMaterial, v.signedTimestampThreshold)
	if err != nil {
		return nil, fmt.Errorf("failed to verify signed timestamps: %w", err)
	}

	summary, err := certificate.SummarizeCertificate(leafCert)
	if err != nil {
		return nil, fmt.Errorf("failed to summarize certificate: %w", err)
	}
	for _, ts := range timestamps {
		if err := verifyMLDSALeafCertificate(ts, leafCert, v.trustedMaterial, intermediates); err != nil {
			return nil, fmt.Errorf("failed to verify leaf certificate: %w", err)
		}
	}

	message := pqc.SignedMessage([sha256.Size]byte(artifactDigest))
	if err := pqc.VerifySignature(leafCert.PublicKey, message, signature); err != nil {
		return nil, fmt.Errorf("failed to verify signature: %w", err)
	}

	var verifiedIdentity *CertificateIdentity
	if policy.RequireIdentities() {
		verifiedIdentity, err = policy.certificateIdentities.Verify(summary)
		if err != nil {
			return nil, fmt.Errorf("failed to verify certificate identity: %w", err)
		}
	}

	var statement *in_toto.Statement
	if envelope != nil {
		statement, err = verifyDSSEEnvelopeStatement(envelope, policy)
		if err != nil {
			return nil, err
		}
	}

	return &IdentityVerificationResult{
		Verified:         true,
		Timestamps:       timestamps,
		Statement:        statement,
		VerifiedIdentity: verifiedIdentity,
		Certificate:      &summary,
	}, nil
}

// KeyVerifier verifies managed key signatures without a transparency log, with
// optional RFC 3161 timestamp verification.
//
// The bundle doesn't identify which key signed it, so KeyVerifier tries each
// trusted ML-DSA key. Use root.NewTrustedPublicKeyVerifiers to set the trusted
// keys.
//
// Timestamp authorities are ignored if the trusted material doesn't have their
// leaf certificate, or has a certificate for them that isn't ML-DSA. This is only
// checked for root.SigstoreTimestampingAuthority. Custom implementations of
// root.TimestampingAuthority need to check this themselves.
type KeyVerifier struct {
	trustedMaterial          root.TrustedMaterial
	signedTimestampThreshold int
	useCurrentTime           bool
	allowNoTimestamp         bool
}

// KeyVerifierOption configures a KeyVerifier.
type KeyVerifierOption func(*KeyVerifier) error

// WithKeySignedTimestamps configures KeyVerifier to require RFC 3161 signed
// timestamps from at least threshold different timestamp authorities, and to
// verify that the signing key was valid at those timestamps.
//
// Use root.TrustedMaterialCollection to combine the trusted keys and timestamp
// authorities.
func WithKeySignedTimestamps(threshold int) KeyVerifierOption {
	return func(v *KeyVerifier) error {
		if threshold < 1 {
			return errors.New("signed timestamp threshold must be at least 1")
		}
		v.signedTimestampThreshold = threshold
		return nil
	}
}

// WithKeyCurrentTime configures KeyVerifier to verify that the signing key is
// valid at the current time. Bundles will stop verifying once the key expires.
// If you plan to rotate keys, use WithKeySignedTimestamps.
func WithKeyCurrentTime() KeyVerifierOption {
	return func(v *KeyVerifier) error {
		v.useCurrentTime = true
		return nil
	}
}

// WithKeyNoObserverTimestamps configures KeyVerifier to not check signed
// timestamps or the signing key's validity period. It can't be used with other
// options.
func WithKeyNoObserverTimestamps() KeyVerifierOption {
	return func(v *KeyVerifier) error {
		v.allowNoTimestamp = true
		return nil
	}
}

// NewKeyVerifier creates a new KeyVerifier backed by the provided TrustedMaterial.
//
// You must set WithKeySignedTimestamps, WithKeyCurrentTime or both, unless you
// set WithKeyNoObserverTimestamps.
func NewKeyVerifier(trustedMaterial root.TrustedMaterial, options ...KeyVerifierOption) (*KeyVerifier, error) {
	if trustedMaterial == nil {
		return nil, errors.New("trustedMaterial must not be nil")
	}
	v := &KeyVerifier{trustedMaterial: trustedMaterial}
	for _, opt := range options {
		if err := opt(v); err != nil {
			return nil, err
		}
	}
	checksTime := v.signedTimestampThreshold > 0 || v.useCurrentTime
	if v.allowNoTimestamp && checksTime {
		return nil, errors.New("specify WithKeyNoObserverTimestamps() without any other verifier options")
	}
	if !v.allowNoTimestamp && !checksTime {
		return nil, errors.New("when initializing a new KeyVerifier, you must specify at least one of " +
			"WithKeySignedTimestamps() or WithKeyCurrentTime(), or exclusively specify WithKeyNoObserverTimestamps()")
	}
	return v, nil
}

// Verify verifies a managed-key-signed VerifiableEntity against the provided policy.
//
// The policy must include WithKey or WithoutIdentitiesUnsafe. The result only
// has timestamps if WithKeySignedTimestamps is set.
func (v *KeyVerifier) Verify(entity VerifiableEntity, pb PolicyBuilder) (*IdentityVerificationResult, error) {
	if entity == nil {
		return nil, errors.New("entity must not be nil")
	}
	if !entity.HasPublicKey() {
		return nil, errors.New("entity was not signed with a managed key")
	}

	policy, err := pb.BuildConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build policy: %w", err)
	}
	if policy.RequireIdentities() {
		return nil, errors.New("can't verify certificate identities: entity was signed with a public key")
	}
	if len(policy.context) > 0 {
		return nil, errors.New("WithContext is only supported by IdentityVerifier")
	}

	artifactDigest, envelope, err := extractIdentityArtifactDigest(entity, policy)
	if err != nil {
		return nil, err
	}
	signature, err := entity.Signature()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signature: %w", err)
	}

	var timestamps []time.Time
	if v.signedTimestampThreshold > 0 {
		timestamps, err = verifyMLDSASignedTimestamps(entity, signature, v.trustedMaterial, v.signedTimestampThreshold)
		if err != nil {
			return nil, fmt.Errorf("failed to verify signed timestamps: %w", err)
		}
	}
	// The current time isn't a signed timestamp, so it isn't included in the result
	validityTimes := timestamps
	if v.useCurrentTime {
		validityTimes = append(validityTimes, time.Now())
	}

	message := pqc.SignedMessage([sha256.Size]byte(artifactDigest))
	publicKey, err := verifyManagedKeySignature(v.trustedMaterial.PublicKeyVerifiers(), message, signature, validityTimes)
	if err != nil {
		if errors.Is(err, errKeyOutsideValidityPeriod) && v.signedTimestampThreshold == 0 {
			if unchecked, tsErr := entity.Timestamps(); tsErr == nil && len(unchecked) > 0 {
				return nil, fmt.Errorf("%w; the entity has signed timestamps that were not checked, use WithKeySignedTimestamps to verify the key at those times", err)
			}
		}
		return nil, err
	}

	var statement *in_toto.Statement
	if envelope != nil {
		statement, err = verifyDSSEEnvelopeStatement(envelope, policy)
		if err != nil {
			return nil, err
		}
	}

	return &IdentityVerificationResult{
		Verified:   true,
		Timestamps: timestamps,
		Statement:  statement,
		PublicKey:  publicKey,
	}, nil
}

var errKeyOutsideValidityPeriod = errors.New("signature matches a trusted public key, but outside of the key's validity period")

// verifyManagedKeySignature verifies the signature with each trusted ML-DSA key
// until one matches, and returns that key. It must be valid at all of the given
// times.
func verifyManagedKeySignature(verifiers []root.TimeConstrainedVerifier, message, signature []byte, times []time.Time) (crypto.PublicKey, error) {
	var foundKey, outsideValidityPeriod bool
	for _, verifier := range verifiers {
		if verifier == nil {
			continue
		}
		pubKey, err := verifier.PublicKey()
		if err != nil {
			continue
		}
		if _, err := pqc.ValidatePublicKey(pubKey); err != nil {
			continue
		}
		foundKey = true
		if err := pqc.VerifySignature(pubKey, message, signature); err != nil {
			continue
		}
		// Keep looking, since the key might be listed again with other validity dates
		if slices.ContainsFunc(times, func(t time.Time) bool { return !verifier.ValidAtTime(t) }) {
			outsideValidityPeriod = true
			continue
		}
		return pubKey, nil
	}

	switch {
	case outsideValidityPeriod:
		return nil, errKeyOutsideValidityPeriod
	case !foundKey:
		return nil, errors.New("no trusted ML-DSA public keys found, supply them with root.NewTrustedPublicKeyVerifiers")
	default:
		return nil, errors.New("signature verification failed: no matching trusted public key")
	}
}
