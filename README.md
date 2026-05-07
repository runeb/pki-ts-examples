# TypeScript PKI Playground

This folder contains small, runnable PKI examples. Each example is independent and writes generated material into `artifacts/`.

## Run

```sh
bun run example:all
```

Or run one example at a time:

```sh
bun run example:ca
bun run example:server-cert
bun run example:verify
bun run example:csr
bun run example:sign
bun run example:crl
bun run example:claim
bun run example:passkey
bun run example:vc
```

## Examples

- `examples/01-create-root-ca.ts` creates a self-signed root CA certificate and private key.
- `examples/02-issue-server-cert.ts` issues a TLS server certificate with SANs from that CA.
- `examples/03-verify-chain-and-hostname.ts` checks issuer signature, CA constraints, EKU, and hostname matching.
- `examples/04-csr-workflow.ts` creates a PKCS#10 CSR, verifies it, and issues a certificate from it.
- `examples/05-sign-and-verify-message.ts` signs data with a private key and verifies with the certificate public key.
- `examples/06-revoke-with-crl.ts` creates and verifies a CRL that revokes the server certificate.
- `examples/07-verifiable-claim.ts` signs a canonical JSON claim, bundles the signer certificate, and verifies signature, trust, and time checks.
- `examples/08-passkey-login.ts` simulates WebAuthn passkey registration and login outside the browser, including challenge, origin, RP ID hash, COSE public key storage, counters, and assertion signature verification.
- `examples/09-w3c-verifiable-credential.ts` creates a W3C-shaped Verifiable Credential with an embedded proof and verifies signature, issuer chain, credential validity, and issuer authorization policy.

The shared code in `src/pki-utils.ts` is limited to setup, PEM I/O, encoding, and small inspection helpers. The examples keep the PKI-specific steps in the example files so the issuer, signing key, subject key, extensions, and verification path stay visible.
