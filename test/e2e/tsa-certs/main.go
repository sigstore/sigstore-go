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

// Command tsa-certs writes an encrypted ML-DSA key and a certificate chain for
// running a timestamp authority in the end-to-end tests.
package main

import (
	"crypto/x509"
	"flag"
	"log"
	"os"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
)

func main() {
	keyPath := flag.String("key", "tsa-key.pem", "path to write the private key to")
	chainPath := flag.String("chain", "tsa-chain.pem", "path to write the certificate chain to")
	password := flag.String("password", "", "password to encrypt the private key with")
	flag.Parse()

	if err := run(*keyPath, *chainPath, *password); err != nil {
		log.Fatal(err)
	}
}

func run(keyPath, chainPath, password string) error {
	root, rootKey, err := testutils.GenerateMLDSARootCa()
	if err != nil {
		return err
	}
	intermediate, intermediateKey, err := testutils.GenerateMLDSASubordinateCa(root, rootKey)
	if err != nil {
		return err
	}
	leaf, leafKey, err := testutils.GenerateMLDSALeafCert(intermediate, intermediateKey)
	if err != nil {
		return err
	}

	chain, err := cryptoutils.MarshalCertificatesToPEM([]*x509.Certificate{leaf, intermediate, root})
	if err != nil {
		return err
	}
	if err := os.WriteFile(chainPath, chain, 0600); err != nil {
		return err
	}
	keyDER, err := cryptoutils.MarshalPrivateKeyToEncryptedDER(leafKey, cryptoutils.StaticPasswordFunc([]byte(password)))
	if err != nil {
		return err
	}
	return os.WriteFile(keyPath, cryptoutils.PEMEncode(cryptoutils.EncryptedSigstorePrivateKeyPEMType, keyDER), 0600)
}
