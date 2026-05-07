import {
  addDays,
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  crypto,
  fingerprint,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  rsaVerificationAlgorithm,
  saveCertificate,
  savePrivateKey,
  writeArtifact,
  x509,
} from "../src/pki-utils";

type VerifiableCredential = UnsignedVerifiableCredential & {
  proof?: CredentialProof;
};

type UnsignedVerifiableCredential = {
  "@context": string[];
  id: string;
  type: string[];
  issuer: {
    id: string;
    name: string;
  };
  validFrom: string;
  validUntil: string;
  credentialSubject: {
    id: string;
    employeeId: string;
    employmentStatus: "active" | "inactive";
    role: string;
  };
  credentialSchema: {
    id: string;
    type: "JsonSchema";
  };
};

type CredentialProof = {
  type: "DataIntegrityProof";
  cryptosuite: "pki-playground-rsa-2026";
  created: string;
  verificationMethod: string;
  proofPurpose: "assertionMethod";
  x509CertificatePem: string;
  proofValue: string;
};

type CredentialProofOptions = Omit<CredentialProof, "proofValue">;

type CredentialVerification = {
  structureValid: boolean;
  proofSignatureValid: boolean;
  issuerSignatureValid: boolean;
  chainBuilt: boolean;
  trustedRootIsCa: boolean;
  issuerMatchesSignerCertificate: boolean;
  verificationMethodMatchesSignerCertificate: boolean;
  signerCertificateCurrentlyValid: boolean;
  signerCertificateCanSignCredentials: boolean;
  issuerAuthorizedForCredentialType: boolean;
  credentialTimeValid: boolean;
  overall: boolean;
};

const vcIssuerPolicyOid = "1.3.6.1.4.1.32473.1.1";
const now = new Date();
const rootKeys = await generateRsaKeyPair();
const vcIssuerKeys = await generateRsaKeyPair();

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

const vcIssuerCert = await x509.X509CertificateGenerator.create({
  serialNumber: randomSerialNumber(),
  subject: "CN=vc-issuer,O=PKI Playground,C=US",
  issuer: trustedRoot.subject,
  notBefore: addDays(now, -1),
  notAfter: addDays(now, 397),
  publicKey: vcIssuerKeys.publicKey,
  signingKey: rootKeys.privateKey,
  signingAlgorithm: rsaSigningAlgorithm,
  extensions: [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
    new x509.CertificatePolicyExtension([vcIssuerPolicyOid], false),
    await x509.SubjectKeyIdentifierExtension.create(vcIssuerKeys.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(trustedRoot.publicKey),
  ],
});

const unsignedCredential: UnsignedVerifiableCredential = {
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://www.w3.org/ns/credentials/examples/v2",
  ],
  id: "urn:uuid:7b7f3e5a-2e23-4931-8efa-9f8fdb088184",
  type: ["VerifiableCredential", "ExampleEmployeeCredential"],
  issuer: {
    id: vcIssuerCert.subject,
    name: "PKI Playground Claims Issuer",
  },
  validFrom: now.toISOString(),
  validUntil: new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString(),
  credentialSubject: {
    id: "did:example:alice",
    employeeId: "E-1001",
    employmentStatus: "active",
    role: "member",
  },
  credentialSchema: {
    id: "https://example.test/schemas/employee-credential.json",
    type: "JsonSchema",
  },
};

const credential = await createVerifiableCredential(
  unsignedCredential,
  vcIssuerCert,
  vcIssuerKeys.privateKey,
);
await saveCertificate("w3c-vc-root-ca.pem", trustedRoot);
await saveCertificate("w3c-vc-issuer-cert.pem", vcIssuerCert);
await savePrivateKey("w3c-vc-issuer-key.pem", vcIssuerKeys.privateKey);
await writeArtifact("w3c-verifiable-credential.json", JSON.stringify(credential, null, 2));

const verification = await verifyVerifiableCredential(credential, trustedRoot);
const tamperedCredential: VerifiableCredential = {
  ...credential,
  credentialSubject: {
    ...credential.credentialSubject,
    employmentStatus: "inactive",
  },
};
const tamperedVerification = await verifyVerifiableCredential(tamperedCredential, trustedRoot);

console.log("Created and verified a W3C-shaped Verifiable Credential");
console.log(`credential type: ${credential.type.join(", ")}`);
console.log(`issuer: ${credential.issuer.id}`);
console.log(`subject: ${credential.credentialSubject.id}`);
console.log(`proof cryptosuite: ${credential.proof?.cryptosuite}`);
console.log(`proof signature valid: ${verification.proofSignatureValid}`);
console.log(`issuer certificate trusted by root: ${verification.issuerSignatureValid}`);
console.log(`issuer authorized for credential type: ${verification.issuerAuthorizedForCredentialType}`);
console.log(`credential time valid: ${verification.credentialTimeValid}`);
console.log(`overall: ${verification.overall}`);
console.log(`tampered employmentStatus overall: ${tamperedVerification.overall}`);
console.log("wrote: artifacts/w3c-verifiable-credential.json");
console.log("wrote: artifacts/w3c-vc-root-ca.pem, artifacts/w3c-vc-issuer-cert.pem, artifacts/w3c-vc-issuer-key.pem");

async function createVerifiableCredential(
  credential: UnsignedVerifiableCredential,
  signerCert: x509.X509Certificate,
  signerPrivateKey: CryptoKey,
): Promise<VerifiableCredential> {
  const proofOptions: CredentialProofOptions = {
    type: "DataIntegrityProof",
    cryptosuite: "pki-playground-rsa-2026",
    created: new Date().toISOString(),
    verificationMethod: await certificateVerificationMethod(signerCert),
    proofPurpose: "assertionMethod",
    x509CertificatePem: signerCert.toString("pem"),
  };
  const proofValue = await crypto.subtle.sign(
    rsaSigningAlgorithm,
    signerPrivateKey,
    proofInput(credential, proofOptions),
  );

  return {
    ...credential,
    proof: {
      ...proofOptions,
      proofValue: bytesToBase64Url(proofValue),
    },
  };
}

async function verifyVerifiableCredential(
  credential: VerifiableCredential,
  trustedRoot: x509.X509Certificate,
): Promise<CredentialVerification> {
  const structureValid = hasExpectedCredentialShape(credential);

  if (!structureValid || !credential.proof) {
    return failedVerification({ structureValid });
  }

  const { proof } = credential;
  const unsignedCredential = withoutProof(credential);
  const proofOptions = withoutProofValue(proof);
  const signerCert = new x509.X509Certificate(proof.x509CertificatePem);
  const signerPublicKey = await signerCert.publicKey.export(rsaVerificationAlgorithm, ["verify"]);

  const proofSignatureValid = await crypto.subtle.verify(
    rsaSigningAlgorithm,
    signerPublicKey,
    base64UrlToBytes(proof.proofValue),
    proofInput(unsignedCredential, proofOptions),
  );
  const issuerSignatureValid = await signerCert.verify({
    publicKey: trustedRoot.publicKey,
    signatureOnly: true,
  });
  const chain = await new x509.X509ChainBuilder({ certificates: [trustedRoot] }).build(signerCert);
  const trustedRootIsCa = trustedRoot.getExtension(x509.BasicConstraintsExtension)?.ca ?? false;
  const issuerMatchesSignerCertificate = credential.issuer.id === signerCert.subject;
  const verificationMethodMatchesSignerCertificate =
    proof.verificationMethod === await certificateVerificationMethod(signerCert);
  const signerCertificateCurrentlyValid = isWithinDateRange(signerCert.notBefore, signerCert.notAfter);
  const signerCertificateCanSignCredentials = hasDigitalSignatureUsage(signerCert);
  const issuerAuthorizedForCredentialType = isAuthorizedEmployeeCredentialIssuer(signerCert, credential);
  const credentialTimeValid = isCredentialTimeValid(credential);
  const chainBuilt = chain.length === 2 && chain[1].serialNumber === trustedRoot.serialNumber;

  return {
    structureValid,
    proofSignatureValid,
    issuerSignatureValid,
    chainBuilt,
    trustedRootIsCa,
    issuerMatchesSignerCertificate,
    verificationMethodMatchesSignerCertificate,
    signerCertificateCurrentlyValid,
    signerCertificateCanSignCredentials,
    issuerAuthorizedForCredentialType,
    credentialTimeValid,
    overall:
      structureValid &&
      proofSignatureValid &&
      issuerSignatureValid &&
      chainBuilt &&
      trustedRootIsCa &&
      issuerMatchesSignerCertificate &&
      verificationMethodMatchesSignerCertificate &&
      signerCertificateCurrentlyValid &&
      signerCertificateCanSignCredentials &&
      issuerAuthorizedForCredentialType &&
      credentialTimeValid,
  };
}

function proofInput(
  credential: UnsignedVerifiableCredential,
  proofOptions: CredentialProofOptions,
): ArrayBuffer {
  return utf8ArrayBuffer(canonicalJson({ credential, proof: proofOptions }));
}

function withoutProof(credential: VerifiableCredential): UnsignedVerifiableCredential {
  const { proof: _proof, ...unsignedCredential } = credential;
  return unsignedCredential;
}

function withoutProofValue(proof: CredentialProof): CredentialProofOptions {
  const { proofValue: _proofValue, ...proofOptions } = proof;
  return proofOptions;
}

async function certificateVerificationMethod(cert: x509.X509Certificate): Promise<string> {
  return `urn:pki-playground:x509:sha256:${(await fingerprint(cert)).replaceAll(":", "")}`;
}

function hasExpectedCredentialShape(credential: VerifiableCredential): boolean {
  return (
    credential["@context"].includes("https://www.w3.org/ns/credentials/v2") &&
    credential.type.includes("VerifiableCredential") &&
    credential.type.includes("ExampleEmployeeCredential") &&
    credential.credentialSchema.type === "JsonSchema" &&
    credential.proof?.type === "DataIntegrityProof" &&
    credential.proof.cryptosuite === "pki-playground-rsa-2026" &&
    credential.proof.proofPurpose === "assertionMethod"
  );
}

function isAuthorizedEmployeeCredentialIssuer(
  cert: x509.X509Certificate,
  credential: VerifiableCredential,
): boolean {
  const policies = cert.getExtension(x509.CertificatePolicyExtension)?.policies ?? [];
  return credential.type.includes("ExampleEmployeeCredential") && policies.includes(vcIssuerPolicyOid);
}

function hasDigitalSignatureUsage(cert: x509.X509Certificate): boolean {
  const usages = cert.getExtension(x509.KeyUsagesExtension)?.usages ?? 0;
  return (usages & x509.KeyUsageFlags.digitalSignature) !== 0;
}

function isWithinDateRange(notBefore: Date, notAfter: Date): boolean {
  const now = Date.now();
  return notBefore.getTime() <= now && now < notAfter.getTime();
}

function isCredentialTimeValid(credential: VerifiableCredential): boolean {
  const now = Date.now();
  const validFrom = Date.parse(credential.validFrom);
  const validUntil = Date.parse(credential.validUntil);

  return Number.isFinite(validFrom) && Number.isFinite(validUntil) && validFrom <= now && now < validUntil;
}

function utf8ArrayBuffer(value: string): ArrayBuffer {
  const bytes = new TextEncoder().encode(value);
  const output = new Uint8Array(bytes.byteLength);
  output.set(bytes);
  return output.buffer;
}

function failedVerification(
  overrides: Partial<CredentialVerification> = {},
): CredentialVerification {
  return {
    structureValid: false,
    proofSignatureValid: false,
    issuerSignatureValid: false,
    chainBuilt: false,
    trustedRootIsCa: false,
    issuerMatchesSignerCertificate: false,
    verificationMethodMatchesSignerCertificate: false,
    signerCertificateCurrentlyValid: false,
    signerCertificateCanSignCredentials: false,
    issuerAuthorizedForCredentialType: false,
    credentialTimeValid: false,
    overall: false,
    ...overrides,
  };
}
