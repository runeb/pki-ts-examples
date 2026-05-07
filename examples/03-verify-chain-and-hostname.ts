import {
  addDays,
  certificateMatchesHostname,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  x509,
} from "../src/pki-utils";
import type { JsonGeneralName } from "@peculiar/x509";

const rootKeys = await generateRsaKeyPair();
const serverKeys = await generateRsaKeyPair();
const now = new Date();

const trustedRoot = await x509.X509CertificateGenerator.createSelfSigned({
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
  issuer: trustedRoot.subject,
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
    await x509.AuthorityKeyIdentifierExtension.create(trustedRoot.publicKey),
  ],
});

const chain = await new x509.X509ChainBuilder({ certificates: [trustedRoot] }).build(serverCert);
const issuerSignatureOk = await serverCert.verify({
  publicKey: trustedRoot.publicKey,
  signatureOnly: true,
});
const rootIsTrustedCa = trustedRoot.getExtension(x509.BasicConstraintsExtension)?.ca ?? false;
const hostnameOk = certificateMatchesHostname(serverCert, "localhost");
const serverAuthOk =
  serverCert
    .getExtension(x509.ExtendedKeyUsageExtension)
    ?.usages.includes(x509.ExtendedKeyUsage.serverAuth) ?? false;

console.log("Verified a local certificate path and TLS server identity checks");
console.log(`chain subjects: ${chain.map((cert) => cert.subject).join(" -> ")}`);
console.log(`issuer signature: ${issuerSignatureOk}`);
console.log(`trusted root has CA basic constraint: ${rootIsTrustedCa}`);
console.log(`serverAuth extended key usage: ${serverAuthOk}`);
console.log(`matches hostname localhost: ${hostnameOk}`);
console.log(`overall: ${issuerSignatureOk && rootIsTrustedCa && hostnameOk && serverAuthOk}`);
