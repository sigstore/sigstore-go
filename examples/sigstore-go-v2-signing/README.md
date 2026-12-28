# v2 Bundle Signing Example

This example signs an artifact with ML-DSA and writes a v2.0 bundle. `--flow` selects one of the three signing functions in `pkg/sign`:

| Flow | Function | Signs with | Transparency log | Signed timestamp |
| --- | --- | --- | --- | --- |
| `--flow=identity` (default) | `IdentityBundle` | An OIDC identity or a key | Yes | Not used |
| `--flow=key` | `KeyBundle` | A key that verifiers already trust | No | Optional |
| `--flow=pki` | `PKIBundle` | A certificate from Fulcio | No | Required |

First, create a file to sign:

```bash
head -c 128 < /dev/urandom > artifact
```

If the file is an in-toto statement, add `--in-toto` to sign it as a DSSE envelope. Use [sigstore-go-v2-verification](../sigstore-go-v2-verification/README.md) to verify the bundle.

## Sign with an identity

By default, the example logs signatures to the Sigstore PQC staging instance (`https://tuf.v2.sigstage.dev`). To sign with an OIDC identity, log in with a browser:

```bash
go run ./examples/sigstore-go-v2-signing -o bundle.json artifact
```

This prints the logged `issuer` and `identity`, which you need for verification. To skip the browser, pass a token with `--id-token`.

To sign with a generated ML-DSA-44 key instead, set where to write its public key:

```bash
go run ./examples/sigstore-go-v2-signing --pub-key-out=pubkey.pem -o bundle.json artifact
```

Use `--signing-config` and `--trusted-root` for a custom or local deployment. The signing config must have an identity transparency log (`majorApiVersion: 3`).

## Sign with a key

Generate an ML-DSA-44 key, sign, and write the public key for the verifier:

```bash
go run ./examples/sigstore-go-v2-signing --flow=key --pub-key-out=pubkey.pem -o bundle.json artifact
```

The private key is discarded after signing. To sign with a key that you keep, such as one in a KMS, implement the `sign.Keypair` interface and pass it to `KeyBundle`.

Add `--tsa-url` to include a signed timestamp.

## Sign with a certificate

Fulcio and the timestamp authority must both use ML-DSA for their whole certificate chain. To start local ones, along with an OIDC provider, run `./test/e2e/start-key-pki-services.sh`. Then sign:

```bash
go run ./examples/sigstore-go-v2-signing --flow=pki \
  --fulcio-url=http://localhost:5555 \
  --id-token="$(curl -s 'http://localhost:8080/token?issuer=http://localhost:8080')" \
  --tsa-url=http://localhost:3004/api/v1/timestamp \
  -o bundle.json artifact
```

With `--flow=key` and `--flow=pki`, pass `--trusted-root` to verify the bundle before it is written. To create one for the local services, see [Create a trusted root](../sigstore-go-v2-verification/README.md#create-a-trusted-root).
