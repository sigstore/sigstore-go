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

package main

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"slices"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
)

const (
	flowIdentity = "identity"
	flowKey      = "key"
	flowPKI      = "pki"
)

var (
	flow             = flag.String("flow", flowIdentity, "How the bundle was signed: \"identity\" requires a transparency log proof, \"key\" verifies with only a key, \"pki\" verifies a certificate")
	trustedRootPath  string
	pubKeyPath       = flag.String("pub-key", "", "Path to a trusted ML-DSA public key (PEM or DER). Required with --flow=key. With --flow=identity, verifies a key instead of an OIDC identity")
	requireTimestamp = flag.Bool("require-timestamp", false, "With --flow=key, require a signed timestamp in the bundle")
	expectedIssuer   = flag.String("expected-issuer", "", "Expected OIDC issuer (required unless --pub-key is set)")
	expectedIdentity = flag.String("expected-identity", "", "Expected OIDC identity (required unless --pub-key is set)")
)

// flagFlows lists the flows for flags that can't be used with all of them.
var flagFlows = map[string][]string{
	"pub-key":           {flowIdentity, flowKey},
	"require-timestamp": {flowKey},
	"expected-issuer":   {flowIdentity, flowPKI},
	"expected-identity": {flowIdentity, flowPKI},
}

func init() {
	flag.StringVar(&trustedRootPath, "trusted-root", "", "Path to trusted_root.json file. Required with --flow=pki and --require-timestamp (defaults to PQC staging TUF with --flow=identity)")
	flag.StringVar(&trustedRootPath, "t", "", "Path to trusted_root.json file. Required with --flow=pki and --require-timestamp (defaults to PQC staging TUF with --flow=identity)")
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	flag.Parse()

	if flag.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] BUNDLE_FILE ARTIFACT_FILE\n", os.Args[0])
		flag.PrintDefaults()
		return errors.New("expected BUNDLE_FILE and ARTIFACT_FILE arguments")
	}
	if err := checkFlags(); err != nil {
		return err
	}

	b, err := bundle.LoadJSONFromPathV2(flag.Arg(0))
	if err != nil {
		return fmt.Errorf("failed to load bundle: %w", err)
	}
	artifactFile, err := os.Open(flag.Arg(1))
	if err != nil {
		return fmt.Errorf("failed to open artifact: %w", err)
	}
	defer artifactFile.Close()
	artifact := verify.WithArtifact(artifactFile)

	var result *verify.IdentityVerificationResult
	switch *flow {
	case flowIdentity:
		result, err = verifyIdentityBundle(b, artifact)
	case flowKey:
		result, err = verifyKeyBundle(b, artifact)
	case flowPKI:
		result, err = verifyPKIBundle(b, artifact)
	default:
		return fmt.Errorf("unknown flow %q, must be identity, key or pki", *flow)
	}
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}

	resultJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal result to JSON: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Verified successfully!")
	fmt.Println(string(resultJSON))
	return nil
}

// verifyIdentityBundle verifies a bundle that was logged to a transparency log,
// and that was signed with an OIDC identity or a key.
func verifyIdentityBundle(b *bundle.BundleV2, artifact verify.ArtifactPolicyOption) (*verify.IdentityVerificationResult, error) {
	var trustedRoot *root.TrustedRoot
	var err error
	if trustedRootPath != "" {
		trustedRoot, err = root.NewTrustedRootFromPath(trustedRootPath)
	} else {
		trustedRoot, err = fetchStagingTrustedRoot()
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load trusted root: %w", err)
	}
	trusted := root.TrustedMaterialCollection{trustedRoot}

	var signer verify.PolicyOption
	if *pubKeyPath != "" {
		trustedKey, err := loadTrustedKey()
		if err != nil {
			return nil, err
		}
		trusted = append(trusted, trustedKey)
		signer = verify.WithKey()
	} else {
		signer, err = expectedCertificateIdentity()
		if err != nil {
			return nil, err
		}
	}

	verifier, err := verify.NewIdentityVerifier(trusted)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(b, verify.NewPolicy(artifact, signer))
}

// verifyKeyBundle verifies a bundle that was signed with a key and isn't in a
// transparency log.
func verifyKeyBundle(b *bundle.BundleV2, artifact verify.ArtifactPolicyOption) (*verify.IdentityVerificationResult, error) {
	if *pubKeyPath == "" {
		return nil, errors.New("--pub-key is required with --flow=key")
	}
	trustedKey, err := loadTrustedKey()
	if err != nil {
		return nil, err
	}
	trusted := root.TrustedMaterialCollection{trustedKey}

	timeOption := verify.WithKeyNoObserverTimestamps()
	if *requireTimestamp {
		if trustedRootPath == "" {
			return nil, errors.New("--trusted-root is required with --require-timestamp")
		}
		trustedRoot, err := root.NewTrustedRootFromPath(trustedRootPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load trusted root: %w", err)
		}
		trusted = append(trusted, trustedRoot)
		timeOption = verify.WithKeySignedTimestamps(1)
	}

	verifier, err := verify.NewKeyVerifier(trusted, timeOption)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(b, verify.NewPolicy(artifact, verify.WithKey()))
}

// verifyPKIBundle verifies a bundle that was signed with a certificate and isn't
// in a transparency log.
func verifyPKIBundle(b *bundle.BundleV2, artifact verify.ArtifactPolicyOption) (*verify.IdentityVerificationResult, error) {
	if trustedRootPath == "" {
		return nil, errors.New("--trusted-root is required with --flow=pki")
	}
	trustedRoot, err := root.NewTrustedRootFromPath(trustedRootPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load trusted root: %w", err)
	}
	identity, err := expectedCertificateIdentity()
	if err != nil {
		return nil, err
	}

	verifier, err := verify.NewPKIVerifier(trustedRoot)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(b, verify.NewPolicy(artifact, identity))
}

// checkFlags returns an error if a flag was set that wouldn't be used.
func checkFlags() error {
	var err error
	flag.Visit(func(f *flag.Flag) {
		if flows, ok := flagFlows[f.Name]; ok && !slices.Contains(flows, *flow) {
			err = fmt.Errorf("--%s can't be used with --flow=%s", f.Name, *flow)
		}
	})
	if err != nil {
		return err
	}
	if *flow == flowKey && trustedRootPath != "" && !*requireTimestamp {
		return errors.New("--trusted-root can only be used with --flow=key if --require-timestamp is set")
	}
	if *pubKeyPath != "" && (*expectedIssuer != "" || *expectedIdentity != "") {
		return errors.New("--expected-issuer and --expected-identity can't be used with --pub-key")
	}
	return nil
}

func fetchStagingTrustedRoot() (*root.TrustedRoot, error) {
	tufClient, err := tuf.New(tuf.DefaultOptions().
		WithRoot(tuf.StagingPQCRoot()).
		WithRepositoryBaseURL(tuf.StagingPQCMirror))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize PQC staging TUF client: %w", err)
	}
	return root.GetTrustedRoot(tufClient)
}

func loadTrustedKey() (root.TrustedMaterial, error) {
	pubKeyBytes, err := os.ReadFile(*pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read public key: %w", err)
	}
	if block, _ := pem.Decode(pubKeyBytes); block != nil {
		pubKeyBytes = block.Bytes
	}
	pubKey, err := x509.ParsePKIXPublicKey(pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	verifier, err := signature.LoadVerifier(pubKey, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("failed to load public key: %w", err)
	}
	// Zero times mean that the key is always valid. If you set a validity period
	// here, --flow=key only checks it with --require-timestamp.
	return root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(verifier, time.Time{}, time.Time{})), nil
}

func expectedCertificateIdentity() (verify.PolicyOption, error) {
	identity, err := verify.NewShortCertificateIdentity(*expectedIssuer, "", *expectedIdentity, "")
	if err != nil {
		return nil, fmt.Errorf("failed to create expected identity: %w", err)
	}
	return verify.WithCertificateIdentity(identity), nil
}
