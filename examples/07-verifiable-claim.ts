import {
  addDays,
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  crypto,
  generateRsaKeyPair,
  randomSerialNumber,
  rsaSigningAlgorithm,
  rsaVerificationAlgorithm,
  saveCertificate,
  savePrivateKey,
  writeArtifact,
  x509,
} from "../src/pki-utils";

type ClaimPayload = {
  issuer: string;
  subject: string;
  issuedAt: string;
  expiresAt: string;
  claims: {
    email: string;
    emailVerified: boolean;
    role: string;
  };
};

type VerifiableClaim = {
  algorithm: "RSASSA-PKCS1-v1_5-SHA256";
  payload: ClaimPayload;
  signerCertificatePem: string;
  signature: string;
};

type ClaimVerification = {
  signatureValid: boolean;
  issuerSignatureValid: boolean;
  chainBuilt: boolean;
  trustedRootIsCa: boolean;
  issuerMatchesSignerCertificate: boolean;
  signerCertificateCurrentlyValid: boolean;
  signerCertificateCanSignClaims: boolean;
  claimTimeValid: boolean;
  overall: boolean;
};

const rootKeys = await generateRsaKeyPair();
const claimSignerKeys = await generateRsaKeyPair();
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

const claimsIssuer = await x509.X509CertificateGenerator.create({
  serialNumber: randomSerialNumber(),
  subject: "CN=claims-issuer,O=PKI Playground,C=US",
  issuer: trustedRoot.subject,
  notBefore: addDays(now, -1),
  notAfter: addDays(now, 397),
  publicKey: claimSignerKeys.publicKey,
  signingKey: rootKeys.privateKey,
  signingAlgorithm: rsaSigningAlgorithm,
  extensions: [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
    await x509.SubjectKeyIdentifierExtension.create(claimSignerKeys.publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(trustedRoot.publicKey),
  ],
});

const payload: ClaimPayload = {
  issuer: claimsIssuer.subject,
  subject: "user:alice@example.test",
  issuedAt: now.toISOString(),
  expiresAt: new Date(now.getTime() + 10 * 60 * 1000).toISOString(),
  claims: {
    email: "alice@example.test",
    emailVerified: true,
    role: "member",
  },
};

const claim = await createVerifiableClaim(payload, claimsIssuer, claimSignerKeys.privateKey);
await saveCertificate("claims-root-ca.pem", trustedRoot);
await saveCertificate("claims-issuer-cert.pem", claimsIssuer);
await savePrivateKey("claims-issuer-key.pem", claimSignerKeys.privateKey);
await writeArtifact("verifiable-claim.json", JSON.stringify(claim, null, 2));

const verification = await verifyVerifiableClaim(claim, trustedRoot);
const tamperedClaim: VerifiableClaim = {
  ...claim,
  payload: {
    ...claim.payload,
    claims: {
      ...claim.payload.claims,
      role: "admin",
    },
  },
};
const tamperedVerification = await verifyVerifiableClaim(tamperedClaim, trustedRoot);

console.log("Created and verified a signed JSON claim");
console.log(`payload: ${canonicalJson(claim.payload)}`);
console.log(`verification`, verification);
console.log(`tampered role`, tamperedVerification);
console.log("wrote: artifacts/verifiable-claim.json");
console.log("wrote: artifacts/claims-root-ca.pem, artifacts/claims-issuer-cert.pem, artifacts/claims-issuer-key.pem");

async function createVerifiableClaim(
  payload: ClaimPayload,
  signerCert: x509.X509Certificate,
  signerPrivateKey: CryptoKey,
): Promise<VerifiableClaim> {
  const canonicalPayload = canonicalJson(payload);
  const signature = await crypto.subtle.sign(
    rsaSigningAlgorithm,
    signerPrivateKey,
    new TextEncoder().encode(canonicalPayload),
  );

  return {
    algorithm: "RSASSA-PKCS1-v1_5-SHA256",
    payload,
    signerCertificatePem: signerCert.toString("pem"),
    signature: bytesToBase64Url(signature),
  };
}

async function verifyVerifiableClaim(
  claim: VerifiableClaim,
  trustedRoot: x509.X509Certificate,
): Promise<ClaimVerification> {
  if (claim.algorithm !== "RSASSA-PKCS1-v1_5-SHA256") {
    return failedVerification();
  }

  const signerCert = new x509.X509Certificate(claim.signerCertificatePem);
  const canonicalPayload = canonicalJson(claim.payload);
  const signerPublicKey = await signerCert.publicKey.export(rsaVerificationAlgorithm, ["verify"]);

  const signatureValid = await crypto.subtle.verify(
    rsaSigningAlgorithm,
    signerPublicKey,
    base64UrlToBytes(claim.signature),
    new TextEncoder().encode(canonicalPayload),
  );
  const issuerSignatureValid = await signerCert.verify({
    publicKey: trustedRoot.publicKey,
    signatureOnly: true,
  });
  const chain = await new x509.X509ChainBuilder({ certificates: [trustedRoot] }).build(signerCert);
  const trustedRootIsCa = trustedRoot.getExtension(x509.BasicConstraintsExtension)?.ca ?? false;
  const issuerMatchesSignerCertificate = claim.payload.issuer === signerCert.subject;
  const signerCertificateCurrentlyValid = isWithinDateRange(signerCert.notBefore, signerCert.notAfter);
  const signerCertificateCanSignClaims = hasDigitalSignatureUsage(signerCert);
  const claimTimeValid = isClaimTimeValid(claim.payload);
  const chainBuilt = chain.length === 2 && chain[1].serialNumber === trustedRoot.serialNumber;

  return {
    signatureValid,
    issuerSignatureValid,
    chainBuilt,
    trustedRootIsCa,
    issuerMatchesSignerCertificate,
    signerCertificateCurrentlyValid,
    signerCertificateCanSignClaims,
    claimTimeValid,
    overall:
      signatureValid &&
      issuerSignatureValid &&
      chainBuilt &&
      trustedRootIsCa &&
      issuerMatchesSignerCertificate &&
      signerCertificateCurrentlyValid &&
      signerCertificateCanSignClaims &&
      claimTimeValid,
  };
}

function hasDigitalSignatureUsage(cert: x509.X509Certificate): boolean {
  const usages = cert.getExtension(x509.KeyUsagesExtension)?.usages ?? 0;
  return (usages & x509.KeyUsageFlags.digitalSignature) !== 0;
}

function isWithinDateRange(notBefore: Date, notAfter: Date): boolean {
  const now = Date.now();
  return notBefore.getTime() <= now && now < notAfter.getTime();
}

function isClaimTimeValid(payload: ClaimPayload): boolean {
  const now = Date.now();
  const issuedAt = Date.parse(payload.issuedAt);
  const expiresAt = Date.parse(payload.expiresAt);

  return Number.isFinite(issuedAt) && Number.isFinite(expiresAt) && issuedAt <= now && now < expiresAt;
}

function failedVerification(): ClaimVerification {
  return {
    signatureValid: false,
    issuerSignatureValid: false,
    chainBuilt: false,
    trustedRootIsCa: false,
    issuerMatchesSignerCertificate: false,
    signerCertificateCurrentlyValid: false,
    signerCertificateCanSignClaims: false,
    claimTimeValid: false,
    overall: false,
  };
}
