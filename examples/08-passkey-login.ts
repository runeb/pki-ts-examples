import { decode, encode } from "cbor-x";

import {
  base64UrlToBytes,
  bytesToBase64Url,
  crypto,
  writeArtifact,
} from "../src/pki-utils";

type ClientData = {
  type: "webauthn.create" | "webauthn.get";
  challenge: string;
  origin: string;
  crossOrigin: false;
};

type RegistrationOptions = {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: [{ type: "public-key"; alg: -7 }];
  authenticatorSelection: {
    residentKey: "required";
    userVerification: "required";
  };
};

type RegistrationResponse = {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    attestationObject: string;
  };
};

type AuthenticationOptions = {
  challenge: string;
  rpId: string;
  allowCredentials: [{ id: string; type: "public-key" }];
  userVerification: "required";
};

type AssertionResponse = {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    authenticatorData: string;
    clientDataJSON: string;
    signature: string;
    userHandle: string;
  };
};

type StoredCredential = {
  credentialId: string;
  publicKeyCose: string;
  signCount: number;
  userHandle: string;
  rpId: string;
};

type BinaryInput = ArrayBuffer | ArrayBufferView<ArrayBufferLike>;
type Bytes = Uint8Array<ArrayBuffer>;

type AuthenticatorCredential = {
  credentialId: Bytes;
  privateKey: CryptoKey;
  publicKeyCose: Bytes;
  signCount: number;
  userHandle: string;
};

type ParsedAuthenticatorData = {
  rpIdHash: Bytes;
  flags: number;
  signCount: number;
  credentialId?: Bytes;
  cosePublicKey?: Bytes;
};

type LoginVerification = {
  credentialIdKnown: boolean;
  challengeValid: boolean;
  originValid: boolean;
  rpIdHashValid: boolean;
  userPresent: boolean;
  userVerified: boolean;
  counterValid: boolean;
  signatureValid: boolean;
  overall: boolean;
};

const flagUserPresent = 0x01;
const flagUserVerified = 0x04;
const flagAttestedCredentialData = 0x40;

const rpId = "example.test";
const origin = `https://${rpId}`;

const registrationOptions: RegistrationOptions = {
  challenge: randomBase64Url(32),
  rp: { id: rpId, name: "PKI Playground" },
  user: {
    id: randomBase64Url(16),
    name: "alice@example.test",
    displayName: "Alice Example",
  },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  authenticatorSelection: {
    residentKey: "required",
    userVerification: "required",
  },
};

const simulatedAuthenticator = await authenticatorCreateCredential(registrationOptions, origin);
const storedCredential = await serverVerifyRegistration(registrationOptions, simulatedAuthenticator.response);

const authenticationOptions: AuthenticationOptions = {
  challenge: randomBase64Url(32),
  rpId,
  allowCredentials: [{ id: storedCredential.credentialId, type: "public-key" }],
  userVerification: "required",
};

const assertion = await authenticatorGetAssertion(
  authenticationOptions,
  origin,
  simulatedAuthenticator.credential,
);
const loginVerification = await serverVerifyAssertion(authenticationOptions, assertion, storedCredential, origin);
const replayVerification = await serverVerifyAssertion(authenticationOptions, assertion, storedCredential, origin);

await writeArtifact(
  "passkey-registration.json",
  JSON.stringify(
    {
      registrationOptions,
      registrationResponse: simulatedAuthenticator.response,
      storedCredential,
    },
    null,
    2,
  ),
);
await writeArtifact(
  "passkey-login.json",
  JSON.stringify(
    {
      authenticationOptions,
      assertion,
      loginVerification,
      replayVerification,
    },
    null,
    2,
  ),
);

console.log("Simulated passkey registration and login");
console.log(`RP ID: ${rpId}`);
console.log(`origin: ${origin}`);
console.log(`stored credential ID: ${storedCredential.credentialId}`);
console.log("registration stored a COSE ES256 public key; the private key stayed with the authenticator");
console.log(`login challenge valid: ${loginVerification.challengeValid}`);
console.log(`origin valid: ${loginVerification.originValid}`);
console.log(`RP ID hash valid: ${loginVerification.rpIdHashValid}`);
console.log(`user present: ${loginVerification.userPresent}`);
console.log(`user verified: ${loginVerification.userVerified}`);
console.log(`signature valid: ${loginVerification.signatureValid}`);
console.log(`counter valid: ${loginVerification.counterValid}`);
console.log(`overall: ${loginVerification.overall}`);
console.log(`replayed assertion overall: ${replayVerification.overall}`);
console.log("wrote: artifacts/passkey-registration.json, artifacts/passkey-login.json");

async function authenticatorCreateCredential(
  options: RegistrationOptions,
  requestOrigin: string,
): Promise<{ credential: AuthenticatorCredential; response: RegistrationResponse }> {
  const keys = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const cosePublicKey = coseKeyFromP256Jwk(publicKeyJwk);
  const credentialId = randomBytes(32);
  const userHandle = options.user.id;

  const clientDataJSON = utf8Bytes(
    JSON.stringify({
      type: "webauthn.create",
      challenge: options.challenge,
      origin: requestOrigin,
      crossOrigin: false,
    } satisfies ClientData),
  );

  const attestedCredentialData = concatBytes(
    zeroBytes(16),
    uint16(credentialId.byteLength),
    credentialId,
    cosePublicKey,
  );
  const authenticatorData = concatBytes(
    await sha256(utf8Bytes(options.rp.id)),
    bytes(new Uint8Array([flagUserPresent | flagUserVerified | flagAttestedCredentialData])),
    uint32(0),
    attestedCredentialData,
  );
  const attestationObject = encode({
    fmt: "none",
    attStmt: {},
    authData: authenticatorData,
  });

  return {
    credential: {
      credentialId,
      privateKey: keys.privateKey,
      publicKeyCose: cosePublicKey,
      signCount: 0,
      userHandle,
    },
    response: {
      id: bytesToBase64Url(credentialId),
      rawId: bytesToBase64Url(credentialId),
      type: "public-key",
      response: {
        clientDataJSON: bytesToBase64Url(clientDataJSON),
        attestationObject: bytesToBase64Url(attestationObject),
      },
    },
  };
}

async function serverVerifyRegistration(
  options: RegistrationOptions,
  response: RegistrationResponse,
): Promise<StoredCredential> {
  const clientData = parseClientData(response.response.clientDataJSON);
  const attestationObject = decode(bytes(base64UrlToBytes(response.response.attestationObject))) as {
    fmt: string;
    attStmt: Record<string, unknown>;
    authData: Uint8Array;
  };
  const authData = parseAuthenticatorData(bytes(attestationObject.authData));
  const expectedRpIdHash = await sha256(utf8Bytes(options.rp.id));

  if (response.type !== "public-key") {
    throw new Error("Registration response is not a public-key credential");
  }
  if (clientData.type !== "webauthn.create") {
    throw new Error("Registration clientDataJSON has the wrong type");
  }
  if (clientData.challenge !== options.challenge) {
    throw new Error("Registration challenge does not match");
  }
  if (clientData.origin !== origin) {
    throw new Error("Registration origin does not match");
  }
  if (attestationObject.fmt !== "none") {
    throw new Error("This example only accepts self-attestation format 'none'");
  }
  if (!bytesEqual(authData.rpIdHash, expectedRpIdHash)) {
    throw new Error("Registration RP ID hash does not match");
  }
  if ((authData.flags & flagUserPresent) === 0 || (authData.flags & flagUserVerified) === 0) {
    throw new Error("Registration did not prove user presence and verification");
  }
  if (!authData.credentialId || !authData.cosePublicKey) {
    throw new Error("Registration did not include attested credential data");
  }
  if (response.rawId !== bytesToBase64Url(authData.credentialId)) {
    throw new Error("Registration rawId does not match credential ID in authenticator data");
  }

  return {
    credentialId: response.rawId,
    publicKeyCose: bytesToBase64Url(authData.cosePublicKey),
    signCount: authData.signCount,
    userHandle: options.user.id,
    rpId: options.rp.id,
  };
}

async function authenticatorGetAssertion(
  options: AuthenticationOptions,
  requestOrigin: string,
  credential: AuthenticatorCredential,
): Promise<AssertionResponse> {
  credential.signCount += 1;

  const clientDataJSON = utf8Bytes(
    JSON.stringify({
      type: "webauthn.get",
      challenge: options.challenge,
      origin: requestOrigin,
      crossOrigin: false,
    } satisfies ClientData),
  );
  const authenticatorData = concatBytes(
    await sha256(utf8Bytes(options.rpId)),
    bytes(new Uint8Array([flagUserPresent | flagUserVerified])),
    uint32(credential.signCount),
  );
  const signedBytes = concatBytes(authenticatorData, await sha256(clientDataJSON));
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    credential.privateKey,
    arrayBuffer(signedBytes),
  );

  return {
    id: bytesToBase64Url(credential.credentialId),
    rawId: bytesToBase64Url(credential.credentialId),
    type: "public-key",
    response: {
      authenticatorData: bytesToBase64Url(authenticatorData),
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      signature: bytesToBase64Url(signature),
      userHandle: credential.userHandle,
    },
  };
}

async function serverVerifyAssertion(
  options: AuthenticationOptions,
  assertion: AssertionResponse,
  storedCredential: StoredCredential,
  expectedOrigin: string,
): Promise<LoginVerification> {
  const credentialIdKnown = assertion.rawId === storedCredential.credentialId;
  const clientData = parseClientData(assertion.response.clientDataJSON);
  const authDataBytes = bytes(base64UrlToBytes(assertion.response.authenticatorData));
  const authData = parseAuthenticatorData(authDataBytes);
  const expectedRpIdHash = await sha256(utf8Bytes(storedCredential.rpId));
  const publicKey = await publicKeyFromCose(storedCredential.publicKeyCose);
  const signedBytes = concatBytes(authDataBytes, await sha256(bytes(base64UrlToBytes(assertion.response.clientDataJSON))));

  const challengeValid = clientData.type === "webauthn.get" && clientData.challenge === options.challenge;
  const originValid = clientData.origin === expectedOrigin;
  const rpIdHashValid = bytesEqual(authData.rpIdHash, expectedRpIdHash);
  const userPresent = (authData.flags & flagUserPresent) !== 0;
  const userVerified = (authData.flags & flagUserVerified) !== 0;
  const counterValid = authData.signCount > storedCredential.signCount;
  const signatureValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    arrayBuffer(base64UrlToBytes(assertion.response.signature)),
    arrayBuffer(signedBytes),
  );

  const overall =
    credentialIdKnown &&
    challengeValid &&
    originValid &&
    rpIdHashValid &&
    userPresent &&
    userVerified &&
    counterValid &&
    signatureValid;

  if (overall) {
    storedCredential.signCount = authData.signCount;
  }

  return {
    credentialIdKnown,
    challengeValid,
    originValid,
    rpIdHashValid,
    userPresent,
    userVerified,
    counterValid,
    signatureValid,
    overall,
  };
}

function coseKeyFromP256Jwk(jwk: JsonWebKey): Bytes {
  if (!jwk.x || !jwk.y) {
    throw new Error("P-256 public JWK is missing coordinates");
  }

  return bytes(
    encode(
      new Map<number, number | Bytes>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, bytes(base64UrlToBytes(jwk.x))],
        [-3, bytes(base64UrlToBytes(jwk.y))],
      ]),
    ),
  );
}

async function publicKeyFromCose(publicKeyCose: string): Promise<CryptoKey> {
  const coseKey = decode(bytes(base64UrlToBytes(publicKeyCose))) as Map<number, number | BinaryInput>;

  if (coseKey.get(1) !== 2 || coseKey.get(3) !== -7 || coseKey.get(-1) !== 1) {
    throw new Error("Stored credential public key is not COSE EC2 P-256 ES256");
  }

  return crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: bytesToBase64Url(coseKey.get(-2) as BinaryInput),
      y: bytesToBase64Url(coseKey.get(-3) as BinaryInput),
      ext: true,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
}

function parseAuthenticatorData(authData: Bytes): ParsedAuthenticatorData {
  if (authData.byteLength < 37) {
    throw new Error("Authenticator data is too short");
  }

  const rpIdHash = bytes(authData.slice(0, 32));
  const flags = authData[32];
  const signCount = new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0, false);

  if ((flags & flagAttestedCredentialData) === 0) {
    return { rpIdHash, flags, signCount };
  }

  let offset = 37;
  offset += 16;
  const credentialIdLength = new DataView(authData.buffer, authData.byteOffset + offset, 2).getUint16(
    0,
    false,
  );
  offset += 2;
  const credentialId = bytes(authData.slice(offset, offset + credentialIdLength));
  offset += credentialIdLength;
  const cosePublicKey = bytes(authData.slice(offset));

  return { rpIdHash, flags, signCount, credentialId, cosePublicKey };
}

function parseClientData(clientDataJsonBase64Url: string): ClientData {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(clientDataJsonBase64Url))) as ClientData;
}

async function sha256(data: BinaryInput): Promise<Bytes> {
  return bytes(await crypto.subtle.digest("SHA-256", arrayBuffer(data)));
}

function randomBase64Url(byteLength: number): string {
  return bytesToBase64Url(randomBytes(byteLength));
}

function randomBytes(byteLength: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(new ArrayBuffer(byteLength)));
}

function uint16(value: number): Bytes {
  const buffer = new ArrayBuffer(2);
  new DataView(buffer).setUint16(0, value, false);
  return new Uint8Array(buffer);
}

function uint32(value: number): Bytes {
  const buffer = new ArrayBuffer(4);
  new DataView(buffer).setUint32(0, value, false);
  return new Uint8Array(buffer);
}

function concatBytes(...items: Bytes[]): Bytes {
  const output = new Uint8Array(
    new ArrayBuffer(items.reduce((size, item) => size + item.byteLength, 0)),
  );
  let offset = 0;

  for (const item of items) {
    output.set(item, offset);
    offset += item.byteLength;
  }

  return output;
}

function bytes(data: BinaryInput): Bytes {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }

  const output = new Uint8Array(new ArrayBuffer(data.byteLength));
  output.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  return output;
}

function arrayBuffer(data: BinaryInput): ArrayBuffer {
  return bytes(data).buffer;
}

function zeroBytes(byteLength: number): Bytes {
  return new Uint8Array(new ArrayBuffer(byteLength));
}

function utf8Bytes(value: string): Bytes {
  return bytes(new TextEncoder().encode(value));
}

function bytesEqual(left: Bytes, right: Bytes): boolean {
  return left.byteLength === right.byteLength && left.every((value, index) => value === right[index]);
}
