import {
  addDays,
  certificateSummary,
  fingerprint,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  saveCertificate,
  savePrivateKey,
  x509,
} from "../src/pki-utils";

const rootKeys = await generateRsaKeyPair();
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

await saveCertificate("root-ca.pem", rootCert);
await savePrivateKey("root-ca-key.pem", rootKeys.privateKey);

console.log("Created a self-signed root CA");
console.log(certificateSummary(rootCert));
console.log(`sha256 fingerprint: ${await fingerprint(rootCert)}`);
console.log(`is CA: ${rootCert.getExtension(x509.BasicConstraintsExtension)?.ca ?? false}`);
console.log("wrote: artifacts/root-ca.pem, artifacts/root-ca-key.pem");
