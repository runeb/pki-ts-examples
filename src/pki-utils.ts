import "reflect-metadata";

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { Crypto } from "@peculiar/webcrypto";
import * as x509 from "@peculiar/x509";
import type { JsonGeneralName } from "@peculiar/x509";

export { x509 };

export const crypto = new Crypto();
x509.cryptoProvider.set(crypto as unknown as globalThis.Crypto);

export const artifactsDir = "artifacts";

export const rsaSigningAlgorithm = {
  name: "RSASSA-PKCS1-v1_5",
} as const satisfies Algorithm;

export const rsaVerificationAlgorithm = {
  ...rsaSigningAlgorithm,
  hash: "SHA-256",
} as const satisfies RsaHashedImportParams;

const rsaKeyGenAlgorithm = {
  ...rsaVerificationAlgorithm,
  modulusLength: 2048,
  publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
} satisfies RsaHashedKeyGenParams;

export async function generateRsaKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(rsaKeyGenAlgorithm, true, ["sign", "verify"]);
}

export async function saveCertificate(fileName: string, cert: x509.X509Certificate): Promise<void> {
  await writeArtifact(fileName, cert.toString("pem"));
}

export async function saveCertificateRequest(
  fileName: string,
  csr: x509.Pkcs10CertificateRequest,
): Promise<void> {
  await writeArtifact(fileName, csr.toString("pem"));
}

export async function saveRevocationList(fileName: string, crl: x509.X509Crl): Promise<void> {
  await writeArtifact(fileName, crl.toString("pem"));
}

export async function savePrivateKey(fileName: string, privateKey: CryptoKey): Promise<void> {
  const exported = await crypto.subtle.exportKey("pkcs8", privateKey);
  await writeArtifact(fileName, pemEncode("PRIVATE KEY", exported));
}

export async function readCertificate(path: string): Promise<x509.X509Certificate> {
  return new x509.X509Certificate(await readFile(path, "utf8"));
}

export async function readPrivateKey(path: string): Promise<CryptoKey> {
  const pem = await readFile(path, "utf8");
  return crypto.subtle.importKey("pkcs8", pemDecode(pem, "PRIVATE KEY"), rsaVerificationAlgorithm, true, [
    "sign",
  ]);
}

export function certificateSummary(cert: x509.X509Certificate): string {
  return [
    `subject: ${cert.subject}`,
    `issuer: ${cert.issuer}`,
    `serial: ${cert.serialNumber}`,
    `valid: ${cert.notBefore.toISOString()} to ${cert.notAfter.toISOString()}`,
  ].join("\n");
}

export async function fingerprint(cert: x509.X509Certificate): Promise<string> {
  const digest = await cert.getThumbprint("SHA-256");
  return hex(new Uint8Array(digest)).match(/.{2}/g)?.join(":") ?? "";
}

export function getSubjectAlternativeNames(cert: x509.X509Certificate): JsonGeneralName[] {
  return cert.getExtension(x509.SubjectAlternativeNameExtension)?.names.toJSON() ?? [];
}

export function certificateMatchesHostname(cert: x509.X509Certificate, hostname: string): boolean {
  const names = getSubjectAlternativeNames(cert);
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const expectedType = isIp ? x509.IP : x509.DNS;

  return names
    .filter((name) => name.type === expectedType)
    .some((name) => dnsOrIpMatches(name.value, hostname));
}

export function artifactPath(fileName: string): string {
  return join(artifactsDir, fileName);
}

export async function writeArtifact(fileName: string, data: string): Promise<void> {
  await mkdir(artifactsDir, { recursive: true });
  await writeFile(artifactPath(fileName), data.endsWith("\n") ? data : `${data}\n`, "utf8");
}

type BinaryInput = ArrayBuffer | ArrayBufferView<ArrayBufferLike>;

export function bytesToBase64(bytes: BinaryInput): string {
  return Buffer.from(new Uint8Array(toArrayBuffer(bytes))).toString("base64");
}

export function bytesToBase64Url(bytes: BinaryInput): string {
  return bytesToBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function base64UrlToBytes(value: string): ArrayBuffer {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(
    Math.ceil(value.length / 4) * 4,
    "=",
  );
  return toArrayBuffer(Buffer.from(base64, "base64"));
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortJsonValue(value));
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }

  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, item]) => [key, sortJsonValue(item)]),
    );
  }

  return value;
}

export function addDays(date: Date, days: number): Date {
  return new Date(date.getTime() + days * 24 * 60 * 60 * 1000);
}

export function randomSerialNumber(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[0] &= 0x7f;
  return hex(bytes);
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function pemEncode(label: string, data: BinaryInput): string {
  const body = bytesToBase64(data).match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function pemDecode(pem: string, label: string): ArrayBuffer {
  const pattern = new RegExp(`-----BEGIN ${label}-----([\\s\\S]+?)-----END ${label}-----`);
  const match = pem.match(pattern);

  if (!match) {
    throw new Error(`No ${label} block found`);
  }

  return toArrayBuffer(Buffer.from(match[1].replace(/\s+/g, ""), "base64"));
}

function toArrayBuffer(data: BinaryInput): ArrayBuffer {
  if (data instanceof ArrayBuffer) {
    return data;
  }

  const output = new Uint8Array(data.byteLength);
  output.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  return output.buffer;
}

function dnsOrIpMatches(pattern: string, hostname: string): boolean {
  if (!pattern.startsWith("*.")) {
    return pattern.toLowerCase() === hostname.toLowerCase();
  }

  const suffix = pattern.slice(1).toLowerCase();
  const normalizedHostname = hostname.toLowerCase();
  return (
    normalizedHostname.endsWith(suffix) &&
    normalizedHostname.split(".").length === suffix.slice(1).split(".").length + 1
  );
}
