import {
  addDays,
  certificateSummary,
  fingerprint,
  generateRsaKeyPair,
  getSubjectAlternativeNames,
  randomSerialNumber,
  rsaSigningAlgorithm,
  saveCertificate,
  savePrivateKey,
  writeArtifact,
  x509,
} from "../src/pki-utils";
import type { JsonGeneralName } from "@peculiar/x509";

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

const hostnames = ["localhost", "api.local.test"];
const sanNames: JsonGeneralName[] = hostnames.map((value) => ({ type: x509.DNS, value }));

const serverCert = await x509.X509CertificateGenerator.create({
  serialNumber: randomSerialNumber(),
  subject: `CN=${hostnames[0]},O=PKI Playground,C=US`,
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
    new x509.SubjectAlternativeNameExtension(
      [...sanNames, { type: x509.IP, value: "127.0.0.1" }],
      false,
    ),
    await x509.SubjectKeyIdentifierExtension.create(serverKeys.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(rootCert.publicKey),
  ],
});

await saveCertificate("root-ca.pem", rootCert);
await savePrivateKey("root-ca-key.pem", rootKeys.privateKey);
await saveCertificate("server-cert.pem", serverCert);
await savePrivateKey("server-key.pem", serverKeys.privateKey);
await writeArtifact("server-chain.pem", `${serverCert.toString("pem")}\n${rootCert.toString("pem")}`);

console.log("Issued a server certificate from the local root CA");
console.log(certificateSummary(serverCert));
console.log(`issuer signature valid: ${await serverCert.verify({ publicKey: rootCert.publicKey, signatureOnly: true })}`);
console.log(`sha256 fingerprint: ${await fingerprint(serverCert)}`);
console.log(`SANs: ${JSON.stringify(getSubjectAlternativeNames(serverCert))}`);
console.log("wrote: artifacts/root-ca.pem, artifacts/root-ca-key.pem");
console.log("wrote: artifacts/server-cert.pem, artifacts/server-key.pem, artifacts/server-chain.pem");
