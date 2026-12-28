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
	"bytes"
	"crypto"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/transparency-dev/formats/proof"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	flowIdentity = "identity"
	flowKey      = "key"
	flowPKI      = "pki"
)

var (
	flow              = flag.String("flow", flowIdentity, "How to sign: \"identity\" logs the signature to a transparency log, \"key\" signs with only a key, \"pki\" signs with a certificate")
	inToto            = flag.Bool("in-toto", false, "Content to sign is an in-toto statement")
	pubKeyOut         = flag.String("pub-key-out", "", "Path to write the PEM public key to. Required with --flow=key. With --flow=identity, signs with a generated ML-DSA-44 key instead of an OIDC identity")
	idToken           = flag.String("id-token", "", "OIDC identity token. Required with --flow=pki. With --flow=identity, defaults to logging in with a browser")
	fulcioURL         = flag.String("fulcio-url", "", "URL of a Fulcio instance that issues ML-DSA certificates. Required with --flow=pki")
	tsaURL            = flag.String("tsa-url", "", "URL of an ML-DSA timestamp authority, including the path. Required with --flow=pki, optional with --flow=key")
	bundleOutPath     string
	signingConfigPath string
	trustedRootPath   string
)

// flagFlows lists the flows for flags that can't be used with all of them.
var flagFlows = map[string][]string{
	"pub-key-out":    {flowIdentity, flowKey},
	"id-token":       {flowIdentity, flowPKI},
	"fulcio-url":     {flowPKI},
	"tsa-url":        {flowKey, flowPKI},
	"signing-config": {flowIdentity},
	"s":              {flowIdentity},
}

func init() {
	flag.StringVar(&bundleOutPath, "out", "bundle.json", "Path to write the v2.0 bundle JSON (use \"-\" for stdout)")
	flag.StringVar(&bundleOutPath, "o", "bundle.json", "Path to write the v2.0 bundle JSON (use \"-\" for stdout)")
	flag.StringVar(&signingConfigPath, "signing-config", "", "Path to signing_config.v0.2.json file for --flow=identity (defaults to PQC staging TUF)")
	flag.StringVar(&signingConfigPath, "s", "", "Path to signing_config.v0.2.json file for --flow=identity (defaults to PQC staging TUF)")
	flag.StringVar(&trustedRootPath, "trusted-root", "", "Path to trusted_root.json file to verify the bundle with before writing it (defaults to PQC staging TUF with --flow=identity when --signing-config is unset)")
	flag.StringVar(&trustedRootPath, "t", "", "Path to trusted_root.json file to verify the bundle with before writing it (defaults to PQC staging TUF with --flow=identity when --signing-config is unset)")
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] FILE_TO_SIGN\n", os.Args[0])
		flag.PrintDefaults()
		return errors.New("expected one FILE_TO_SIGN argument")
	}
	if err := checkFlags(); err != nil {
		return err
	}

	artifactFile, err := os.Open(flag.Arg(0))
	if err != nil {
		return fmt.Errorf("failed to open artifact: %w", err)
	}
	defer artifactFile.Close()
	var content sign.Content = &sign.PlainData{DataReader: artifactFile}
	if *inToto {
		statement, err := io.ReadAll(artifactFile)
		if err != nil {
			return fmt.Errorf("failed to read statement: %w", err)
		}
		content = &sign.DSSEData{Data: statement, PayloadType: "application/vnd.in-toto+json"}
	}

	var bundle *bundleV2.Bundle
	switch *flow {
	case flowIdentity:
		bundle, err = signWithIdentityBundle(content)
	case flowKey:
		bundle, err = signWithKeyBundle(content)
	case flowPKI:
		bundle, err = signWithPKIBundle(content)
	default:
		return fmt.Errorf("unknown flow %q, must be identity, key or pki", *flow)
	}
	if err != nil {
		return fmt.Errorf("failed to sign: %w", err)
	}

	return writeBundle(bundle)
}

// signWithIdentityBundle signs with an OIDC identity or a generated key, and
// logs the signature to a transparency log.
func signWithIdentityBundle(content sign.Content) (*bundleV2.Bundle, error) {
	signingConfig, trustedRoot, err := loadIdentityConfig()
	if err != nil {
		return nil, err
	}
	rekorServices, err := root.SelectServices(
		signingConfig.RekorLogURLs(),
		signingConfig.RekorLogURLsConfig(),
		sign.IdentityRekorAPIVersions,
		time.Now(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to select identity transparency log: %w", err)
	}
	opts := sign.IdentityBundleOptions{
		TransparencyLog: sign.NewIdentityRekorClient(rekorServices[0].URL, sign.WithIdentityRekorRetries(1)),
		TrustedRoot:     trustedRoot,
	}

	if *pubKeyOut != "" {
		keypair, err := sign.NewMLDSAKeypair()
		if err != nil {
			return nil, fmt.Errorf("failed to generate key: %w", err)
		}
		opts.TrustedRoot, err = withTrustedKey(trustedRoot, keypair)
		if err != nil {
			return nil, err
		}
		bundle, err := sign.IdentityBundle(content, &sign.PublicKeyCredential{Keypair: keypair}, opts)
		if err != nil {
			return nil, err
		}
		return bundle, writePublicKey(keypair)
	}

	token := *idToken
	if token == "" {
		oidcService, err := root.SelectService(signingConfig.OIDCProviderURLs(), []uint32{1}, time.Now())
		if err != nil {
			return nil, fmt.Errorf("failed to select OIDC provider: %w", err)
		}
		tok, err := oauthflow.OIDConnect(oidcService.URL, "sigstore", "", "", oauthflow.DefaultIDTokenGetter)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch OIDC identity token: %w", err)
		}
		token = tok.RawString
	}
	bundle, err := sign.IdentityBundle(content, &sign.OIDCCredential{Token: token}, opts)
	if err != nil {
		return nil, err
	}
	printLoggedIdentity(bundle)
	return bundle, nil
}

// signWithKeyBundle signs with a generated key, without a transparency log.
func signWithKeyBundle(content sign.Content) (*bundleV2.Bundle, error) {
	if *pubKeyOut == "" {
		return nil, errors.New("--pub-key-out is required with --flow=key, since the bundle doesn't include the key")
	}
	keypair, err := sign.NewMLDSAKeypair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}
	trustedRoot, err := loadTrustedRoot()
	if err != nil {
		return nil, err
	}
	trustedRoot, err = withTrustedKey(trustedRoot, keypair)
	if err != nil {
		return nil, err
	}

	opts := sign.KeyBundleOptions{TrustedRoot: trustedRoot}
	if *tsaURL != "" {
		opts.TimestampAuthorities = []*sign.TimestampAuthority{
			sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{URL: *tsaURL}),
		}
	}
	bundle, err := sign.KeyBundle(content, keypair, opts)
	if err != nil {
		return nil, err
	}
	return bundle, writePublicKey(keypair)
}

// signWithPKIBundle signs with a certificate from Fulcio and a signed timestamp,
// without a transparency log.
func signWithPKIBundle(content sign.Content) (*bundleV2.Bundle, error) {
	if *fulcioURL == "" || *idToken == "" || *tsaURL == "" {
		return nil, errors.New("--fulcio-url, --id-token and --tsa-url are required with --flow=pki")
	}
	keypair, err := sign.NewMLDSAKeypair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}
	trustedRoot, err := loadTrustedRoot()
	if err != nil {
		return nil, err
	}

	return sign.PKIBundle(content, keypair, sign.PKIBundleOptions{
		CertificateProvider:        sign.NewFulcio(&sign.FulcioOptions{BaseURL: *fulcioURL}),
		CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: *idToken},
		TimestampAuthorities: []*sign.TimestampAuthority{
			sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{URL: *tsaURL}),
		},
		TrustedRoot: trustedRoot,
	})
}

// checkFlags returns an error if a flag was set that the flow doesn't use.
func checkFlags() error {
	var err error
	flag.Visit(func(f *flag.Flag) {
		if flows, ok := flagFlows[f.Name]; ok && !slices.Contains(flows, *flow) {
			err = fmt.Errorf("--%s can't be used with --flow=%s", f.Name, *flow)
		}
	})
	return err
}

// loadIdentityConfig loads the signing config and trusted root from files if
// they're set, or from PQC staging.
func loadIdentityConfig() (*root.SigningConfig, root.TrustedMaterial, error) {
	trustedRoot, err := loadTrustedRoot()
	if err != nil {
		return nil, nil, err
	}
	if signingConfigPath != "" {
		signingConfig, err := root.NewSigningConfigFromPath(signingConfigPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load signing config: %w", err)
		}
		return signingConfig, trustedRoot, nil
	}

	tufClient, err := tuf.New(tuf.DefaultOptions().
		WithRoot(tuf.StagingPQCRoot()).
		WithRepositoryBaseURL(tuf.StagingPQCMirror))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize PQC staging TUF client: %w", err)
	}
	signingConfig, err := root.GetSigningConfig(tufClient)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch signing config from TUF: %w", err)
	}
	if trustedRoot == nil {
		trustedRoot, err = root.GetTrustedRoot(tufClient)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to fetch trusted root from TUF: %w", err)
		}
	}
	return signingConfig, trustedRoot, nil
}

// loadTrustedRoot returns nil if --trusted-root isn't set.
func loadTrustedRoot() (root.TrustedMaterial, error) {
	if trustedRootPath == "" {
		return nil, nil
	}
	trustedRoot, err := root.NewTrustedRootFromPath(trustedRootPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load trusted root: %w", err)
	}
	return trustedRoot, nil
}

// withTrustedKey adds the generated key to the trusted root, so that the bundle
// can be verified after signing. It returns nil if there's no trusted root.
func withTrustedKey(trustedRoot root.TrustedMaterial, keypair sign.Keypair) (root.TrustedMaterial, error) {
	if trustedRoot == nil {
		return nil, nil
	}
	verifier, err := signature.LoadVerifier(keypair.GetPublicKey(), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("failed to load public key: %w", err)
	}
	return root.TrustedMaterialCollection{
		trustedRoot,
		root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(verifier, time.Time{}, time.Time{})),
	}, nil
}

func writePublicKey(keypair sign.Keypair) error {
	pubKeyPEM, err := keypair.GetPublicKeyPem()
	if err != nil {
		return fmt.Errorf("failed to encode public key: %w", err)
	}
	if err := os.WriteFile(*pubKeyOut, []byte(pubKeyPEM), 0600); err != nil {
		return fmt.Errorf("failed to write public key: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Wrote public key to %s\n", *pubKeyOut)
	return nil
}

func printLoggedIdentity(bundle *bundleV2.Bundle) {
	var tlogProof proof.TLogProof
	if err := tlogProof.Unmarshal(bundle.GetVerificationMaterial().GetTransparencyLogProof().GetProof()); err != nil {
		return
	}
	for line := range bytes.SplitSeq(tlogProof.ExtraData, []byte("\n")) {
		if k, v, ok := strings.Cut(string(line), ":"); ok && (k == "issuer" || k == "identity") {
			fmt.Fprintf(os.Stderr, "%s: %s\n", k, v)
		}
	}
}

func writeBundle(bundle *bundleV2.Bundle) error {
	bundleJSON, err := protojson.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("failed to marshal bundle to JSON: %w", err)
	}
	if bundleOutPath == "-" {
		fmt.Println(string(bundleJSON))
		return nil
	}
	if err := os.WriteFile(bundleOutPath, append(bundleJSON, '\n'), 0600); err != nil {
		return fmt.Errorf("failed to write bundle: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Wrote bundle to %s\n", bundleOutPath)
	return nil
}
