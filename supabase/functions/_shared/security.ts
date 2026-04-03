const LICENSE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randomString(length: number) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let value = "";

  for (const byte of bytes) {
    value += LICENSE_ALPHABET[byte % LICENSE_ALPHABET.length];
  }

  return value;
}

export function generateLicenseKey() {
  return ["PI", randomString(5), randomString(5), randomString(5), randomString(5)].join("-");
}

export function generateActivationToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const payload = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  return `${crypto.randomUUID()}.${payload}`;
}

export async function sha256Hex(value: string) {
  const bytes = new TextEncoder().encode(value);
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  const hashBytes = new Uint8Array(hashBuffer);
  return Array.from(hashBytes).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function isoNow() {
  return new Date().toISOString();
}

export function addHours(baseIso: string, hours: number) {
  const date = new Date(baseIso);
  date.setHours(date.getHours() + hours);
  return date.toISOString();
}
