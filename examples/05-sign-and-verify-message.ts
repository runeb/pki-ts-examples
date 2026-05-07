import {
  addDays,
  bytesToBase64Url,
  crypto,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  rsaVerificationAlgorithm,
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
    new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth], false),
    new x509.SubjectAlternativeNameExtension([{ type: x509.DNS, value: "localhost" }], false),
    await x509.SubjectKeyIdentifierExtension.create(serverKeys.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(rootCert.publicKey),
  ],
});

const message = "PKI binds this signature to the public key in the signer certificate";
const messageBytes = new TextEncoder().encode(message);
const signature = await crypto.subtle.sign(rsaSigningAlgorithm, serverKeys.privateKey, messageBytes);
const verificationKey = await serverCert.publicKey.export(rsaVerificationAlgorithm, ["verify"]);

const certTrustedByRoot = await serverCert.verify({
  publicKey: rootCert.publicKey,
  signatureOnly: true,
});
const ok = await crypto.subtle.verify(
  rsaSigningAlgorithm,
  verificationKey,
  signature,
  messageBytes,
);
const tamperedOk = await crypto.subtle.verify(
  rsaSigningAlgorithm,
  verificationKey,
  signature,
  new TextEncoder().encode(`${message}.`),
);

console.log("Signed a message with a private key and verified it with the certificate public key");
console.log(`message: ${message}`);
console.log(`signer certificate trusted by root: ${certTrustedByRoot}`);
console.log(`signature base64url: ${bytesToBase64Url(signature)}`);
console.log(`valid signature: ${ok}`);
console.log(`valid after message tamper: ${tamperedOk}`);
