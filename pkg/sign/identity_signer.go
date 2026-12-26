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

package sign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	"github.com/sigstore/sigstore-go/internal/pqc"
	verifyBundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const bundleV20MediaType = "application/vnd.dev.sigstore.bundle.v2.0+json"

// IdentityBundleOptions configures the IdentityBundle signing flow.
type IdentityBundleOptions struct {
	// TransparencyLog to submit the entry to and obtain a c2sp.org/tlog-proof from.
	TransparencyLog IdentityTransparencyLog
	// Optional context for network requests.
	Context context.Context
	// Optional trusted root to verify the signed bundle.
	TrustedRoot root.TrustedMaterial
}

// IdentityBundle creates a Bundle V2 using the transparent signature flow
// with either an OIDC token or a public key credential.
func IdentityBundle(content Content, cred IdentityCredential, opts IdentityBundleOptions) (*bundleV2.Bundle, error) {
	if err := validateContent(content); err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, errors.New("credential must not be nil")
	}
	if opts.TransparencyLog == nil {
		return nil, errors.New("transparency log is required for IdentityBundle")
	}

	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	digest, err := hashContent(content)
	if err != nil {
		return nil, err
	}

	req, err := cred.ToIdentityRequestV001(ctx, digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create identity request: %w", err)
	}

	proof, err := opts.TransparencyLog.GetIdentityTransparencyLogEntry(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to get transparency log entry: %w", err)
	}
	if proof == nil {
		return nil, errors.New("transparency log returned nil proof")
	}

	if sig := req.GetPublicKey().GetSignature(); len(sig) > 0 {
		proof.Signature = &bundleV2.Signature{
			Signature: sig,
		}
	}

	bundle := newBundleV2(content, &bundleV2.VerificationMaterial{
		Content: &bundleV2.VerificationMaterial_TransparencyLogProof{
			TransparencyLogProof: proof,
		},
	})

	if opts.TrustedRoot != nil {
		iv, err := verify.NewIdentityVerifier(opts.TrustedRoot)
		if err != nil {
			return nil, err
		}
		b, err := verifyBundle.NewBundleV2(bundle)
		if err != nil {
			return nil, err
		}
		var policyOpts []verify.PolicyOption
		if pk := req.GetPublicKey(); pk != nil {
			policyOpts = append(policyOpts, verify.WithKey())
			if len(pk.GetContext()) > 0 {
				policyOpts = append(policyOpts, verify.WithContext(pk.GetContext()))
			}
		} else {
			policyOpts = append(policyOpts, verify.WithoutIdentitiesUnsafe())
		}
		policy := verify.NewPolicy(selfVerifyArtifactPolicy(bundle, digest), policyOpts...)
		if _, err := iv.Verify(b, policy); err != nil {
			return nil, err
		}
	}

	return bundle, nil
}

func validateContent(content Content) error {
	if content == nil {
		return errors.New("content must not be nil")
	}
	if d, ok := content.(*DSSEData); ok && (d == nil || len(d.Data) == 0 || d.PayloadType == "") {
		return errors.New("DSSEData must have non-empty data and payload type")
	}
	return nil
}

// hashContent returns the SHA-256 digest of the artifact or DSSE
// pre-authentication encoding. StreamingContent is hashed as it's read.
func hashContent(content Content) ([sha256.Size]byte, error) {
	var r io.Reader
	if streamingContent, ok := content.(StreamingContent); ok {
		var err error
		r, err = streamingContent.PreAuthEncodingReader()
		if err != nil {
			return [sha256.Size]byte{}, err
		}
	} else {
		r = bytes.NewReader(content.PreAuthEncoding())
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, r); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("hashing content: %w", err)
	}
	return [sha256.Size]byte(hasher.Sum(nil)), nil
}

// newBundleV2 creates a v2 bundle. The payload is only set for DSSE content.
func newBundleV2(content Content, material *bundleV2.VerificationMaterial) *bundleV2.Bundle {
	bundle := &bundleV2.Bundle{
		MediaType:            bundleV20MediaType,
		VerificationMaterial: material,
	}
	if d, ok := content.(*DSSEData); ok {
		bundle.Payload = &bundleV2.Payload{
			Payload:     d.Data,
			PayloadType: d.PayloadType,
		}
	}
	return bundle
}

type PKIBundleOptions struct {
	// CertificateProvider to obtain a single leaf code-signing certificate from (e.g. a Fulcio instance).
	CertificateProvider CertificateProvider
	// Optional CertificateChainProvider for private CA deployments with intermediate certificates.
	// Takes precedence over CertificateProvider and stores the leaf certificate and intermediates in the bundle.
	CertificateChainProvider CertificateChainProvider
	// Options for the certificate provider (such as the OIDC IDToken required by Fulcio).
	CertificateProviderOptions *CertificateProviderOptions
	// List of RFC 3161 timestamp authorities to timestamp the signature. At least one is required.
	TimestampAuthorities []*TimestampAuthority
	// Optional context for network requests.
	Context context.Context
	// Optional trusted root to verify the signed bundle.
	TrustedRoot root.TrustedMaterial
}

// PKIBundle creates a Bundle V2 using the PKI signing flow with a certificate authority
// and RFC 3161 timestamp authority.
func PKIBundle(_ Content, _ Keypair, _ PKIBundleOptions) (*bundleV2.Bundle, error) {
	return nil, errors.New("not implemented")
}

type KeyBundleOptions struct {
	// Optional list of timestamp authorities to contact for inclusion in bundle.
	TimestampAuthorities []*TimestampAuthority
	// Optional context for network requests.
	Context context.Context
	// Optional trusted root to verify the signed bundle. It needs the public key,
	// which can be added with root.NewTrustedPublicKeyVerifiers, and any timestamp
	// authorities used. Combine the two with root.TrustedMaterialCollection.
	TrustedRoot root.TrustedMaterial
}

// KeyBundle creates a Bundle V2 using a managed signing keypair, with optional
// RFC 3161 timestamps and without logging to a transparency log.
//
// The keypair must be ML-DSA-44, ML-DSA-65 or ML-DSA-87. The bundle doesn't
// include the public key or a key hint, so verifiers need to have the key
// already.
func KeyBundle(content Content, keypair Keypair, opts KeyBundleOptions) (*bundleV2.Bundle, error) {
	if err := validateContent(content); err != nil {
		return nil, err
	}
	if err := validateMLDSAKeypair(keypair); err != nil {
		return nil, err
	}

	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	digest, err := hashContent(content)
	if err != nil {
		return nil, err
	}
	signature, err := signDigestV2(ctx, keypair, digest)
	if err != nil {
		return nil, err
	}

	publicKey := &bundleV2.PublicKey{
		Signature: &bundleV2.Signature{Signature: signature},
	}
	if len(opts.TimestampAuthorities) > 0 {
		signedTimestamps, err := requestTimestamps(ctx, opts.TimestampAuthorities, signature)
		if err != nil {
			return nil, fmt.Errorf("failed to get signed timestamp: %w", err)
		}
		publicKey.Timestamps = &bundleV2.TimestampVerificationData{Rfc3161Timestamps: signedTimestamps}
	}

	bundle := newBundleV2(content, &bundleV2.VerificationMaterial{
		Content: &bundleV2.VerificationMaterial_PublicKey{PublicKey: publicKey},
	})

	if opts.TrustedRoot != nil {
		verifierOpt := verify.WithKeyNoObserverTimestamps()
		if len(opts.TimestampAuthorities) > 0 {
			verifierOpt = verify.WithKeySignedTimestamps(len(opts.TimestampAuthorities))
		}
		kv, err := verify.NewKeyVerifier(opts.TrustedRoot, verifierOpt)
		if err != nil {
			return nil, err
		}
		b, err := verifyBundle.NewBundleV2(bundle)
		if err != nil {
			return nil, err
		}
		if _, err := kv.Verify(b, verify.NewPolicy(selfVerifyArtifactPolicy(bundle, digest), verify.WithKey())); err != nil {
			return nil, err
		}
	}

	return bundle, nil
}

func validateMLDSAKeypair(keypair Keypair) error {
	if keypair == nil {
		return errors.New("keypair must not be nil")
	}
	if _, err := pqc.ValidatePublicKey(keypair.GetPublicKey()); err != nil {
		return fmt.Errorf("invalid keypair: %w", err)
	}
	return nil
}

// signDigestV2 signs the domain-separated message for a digest and checks the
// signature with the keypair's public key.
func signDigestV2(ctx context.Context, keypair Keypair, digest [sha256.Size]byte) ([]byte, error) {
	message := pqc.SignedMessage(digest)
	signature, _, err := keypair.SignData(ctx, message)
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}
	// Key and PKI bundles are not uploaded to a transparency log, which would
	// otherwise reject an invalid signature. This catches Keypair implementations
	// that sign the wrong bytes, such as a hash of the message.
	if err := pqc.VerifySignature(keypair.GetPublicKey(), message, signature); err != nil {
		return nil, fmt.Errorf("keypair returned a signature that does not verify: %w", err)
	}
	return signature, nil
}

// selfVerifyArtifactPolicy returns the artifact policy for verifying a bundle
// right after signing it. For DSSE, there's no artifact to compare with the
// statement's subjects.
func selfVerifyArtifactPolicy(bundle *bundleV2.Bundle, digest [sha256.Size]byte) verify.ArtifactPolicyOption {
	if bundle.GetPayload() != nil {
		return verify.WithoutArtifactUnsafe()
	}
	return verify.WithArtifactDigest("sha256", digest[:])
}
