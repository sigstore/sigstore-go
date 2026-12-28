# v2 Bundle Verification Example

This example verifies v2.0 bundles from [sigstore-go-v2-signing](../sigstore-go-v2-signing/README.md) and prints the result as JSON. Set `--flow` to the flow that the bundle was signed with. It selects one of the three verifiers in `pkg/verify`:

| Flow | Verifier | Requires |
| --- | --- | --- |
| `--flow=identity` (default) | `IdentityVerifier` | A transparency log proof, and an expected identity or a key |
| `--flow=key` | `KeyVerifier` | A key, and optionally a signed timestamp |
| `--flow=pki` | `PKIVerifier` | A certificate with the expected identity, and a signed timestamp |

If the bundle contains an in-toto statement, pass the artifact that the statement is about.

## Verify an identity

By default, the trusted root comes from the Sigstore PQC staging instance (`https://tuf.v2.sigstage.dev`). For a custom or local deployment, set `--trusted-root`.

If the bundle was signed with an OIDC identity:

```bash
go run ./examples/sigstore-go-v2-verification --expected-issuer=<issuer> --expected-identity=<identity> bundle.json artifact
```

If it was signed with a key:

```bash
go run ./examples/sigstore-go-v2-verification --pub-key=pubkey.pem bundle.json artifact
```

## Verify with a key

```bash
go run ./examples/sigstore-go-v2-verification --flow=key --pub-key=pubkey.pem bundle.json artifact
```

To also require a signed timestamp, pass a [trusted root](#create-a-trusted-root) that contains the timestamp authority:

```bash
go run ./examples/sigstore-go-v2-verification --flow=key --pub-key=pubkey.pem \
  --require-timestamp --trusted-root=trusted_root.json bundle.json artifact
```

## Verify a certificate

The [trusted root](#create-a-trusted-root) must contain the certificate authority and the timestamp authority:

```bash
go run ./examples/sigstore-go-v2-verification --flow=pki --trusted-root=trusted_root.json \
  --expected-issuer=http://localhost:8080 --expected-identity=foo@bar.com bundle.json artifact
```

## Create a trusted root

For the local services started by `./test/e2e/start-key-pki-services.sh`, download the certificates of Fulcio and the timestamp authority, and create `trusted_root.json` with [cosign](https://github.com/sigstore/cosign):

```bash
curl -s http://localhost:5555/api/v1/rootCert > ca.pem
curl -s http://localhost:3004/api/v1/timestamp/certchain > tsa.pem
cosign trusted-root create \
  --fulcio="url=http://localhost:5555,certificate-chain=ca.pem" \
  --tsa="url=http://localhost:3004,certificate-chain=tsa.pem" \
  --out trusted_root.json
```
