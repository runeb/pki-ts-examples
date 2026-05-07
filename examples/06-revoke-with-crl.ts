import {
  addDays,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  saveRevocationList,
  x509,
} from "../src/pki-utils";

const rootKeys = await generateRsaKeyPair();
const serverKeys = await generateRsaKeyPair();
const now = new Date();

const rootCert = await x509.X509CertificateGenerator.createSelfSigned({
  serialNumber: randomSerialNumber(),
  name: "CN=Local TypeScript Root CA,O=PKI Playground,C=US",
  notBefore: addDays(now, -1),
  notAfter: addDays(now, 3650),
  signingAlgorithm: rsaSigningAlgorithm,
  keys: rootKeys,
  extensions: [
    new x509.BasicConstraintsExtension(true, 1, true),
    new x509.KeyUsagesExtension(
      x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign,
      true,
    ),
    await x509.SubjectKeyIdentifierExtension.create(rootKeys.publicKey),
  ],
});

const serverCert = await x509.X509CertificateGenerator.create({
  serialNumber: randomSerialNumber(),
  subject: "CN=localhost,O=PKI Playground,C=US",
  issuer: rootCert.subject,
  notBefore: addDays(now, -1),
  notAfter: addDays(now, 397),
  publicKey: serverKeys.publicKey,
  signingKey: rootKeys.privateKey,
  signingAlgorithm: rsaSigningAlgorithm,
  extensions: [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(
      x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment,
      true,
    ),
    await x509.SubjectKeyIdentifierExtension.create(serverKeys.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(rootCert.publicKey),
  ],
});

const crl = await x509.X509CrlGenerator.create({
  issuer: rootCert.subject,
  thisUpdate: now,
  nextUpdate: addDays(now, 30),
  signingAlgorithm: rsaSigningAlgorithm,
  signingKey: rootKeys.privateKey,
  entries: [
    {
      serialNumber: serverCert.serialNumber,
      revocationDate: now,
      reason: x509.X509CrlReason.keyCompromise,
    },
  ],
});

await saveRevocationList("root-ca.crl.pem", crl);

const crlSignatureOk = await crl.verify({ publicKey: rootCert.publicKey });
const revoked = crl.findRevoked(serverCert);

console.log("Created a certificate revocation list signed by the root CA");
console.log(`CRL issuer: ${crl.issuer}`);
console.log(`CRL signature valid: ${crlSignatureOk}`);
console.log(`server cert revoked: ${revoked !== null}`);
console.log(`revoked serial: ${revoked?.serialNumber ?? "n/a"}`);
console.log("wrote: artifacts/root-ca.crl.pem");
