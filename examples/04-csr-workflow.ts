import {
  addDays,
  certificateSummary,
  generateRsaKeyPair,
  getSubjectAlternativeNames,
  randomSerialNumber,
  rsaSigningAlgorithm,
  saveCertificate,
  saveCertificateRequest,
  savePrivateKey,
  x509,
} from "../src/pki-utils";

const rootKeys = await generateRsaKeyPair();
const requestKeys = await generateRsaKeyPair();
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

const csr = await x509.Pkcs10CertificateRequestGenerator.create({
  name: "CN=requested.local.test,O=PKI Playground,C=US",
  keys: requestKeys,
  signingAlgorithm: rsaSigningAlgorithm,
  extensions: [
    new x509.SubjectAlternativeNameExtension(
      [
        { type: x509.DNS, value: "requested.local.test" },
        { type: x509.DNS, value: "www.requested.local.test" },
      ],
      false,
    ),
    new x509.KeyUsagesExtension(
      x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment,
      true,
    ),
    new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth], false),
  ],
});

const csrSignatureOk = await csr.verify();

if (!csrSignatureOk) {
  throw new Error("CSR signature verification failed");
}

const issuedCert = await x509.X509CertificateGenerator.create({
  serialNumber: randomSerialNumber(),
  subject: csr.subject,
  issuer: rootCert.subject,
  notBefore: addDays(now, -1),
  notAfter: addDays(now, 397),
  publicKey: csr.publicKey,
  signingKey: rootKeys.privateKey,
  signingAlgorithm: rsaSigningAlgorithm,
  extensions: [
    new x509.BasicConstraintsExtension(false, undefined, true),
    ...csr.extensions,
    await x509.SubjectKeyIdentifierExtension.create(csr.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(rootCert.publicKey),
  ],
});

await saveCertificateRequest("requested-server.csr.pem", csr);
await savePrivateKey("requested-server-key.pem", requestKeys.privateKey);
await saveCertificate("requested-server-cert.pem", issuedCert);

console.log("Created a CSR, verified it, and issued a certificate from it");
console.log(`CSR subject: ${csr.subject}`);
console.log(`CSR signature valid: ${csrSignatureOk}`);
console.log(certificateSummary(issuedCert));
console.log(`issued cert signature valid: ${await issuedCert.verify({ publicKey: rootCert.publicKey, signatureOnly: true })}`);
console.log(`issued cert SANs: ${JSON.stringify(getSubjectAlternativeNames(issuedCert))}`);
console.log(
  "wrote: artifacts/requested-server.csr.pem, artifacts/requested-server-key.pem, artifacts/requested-server-cert.pem",
);
