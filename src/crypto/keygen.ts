import forge from 'node-forge';

/**
 * Generate an RSA key pair using the native Web Crypto API.
 * This is orders of magnitude faster than node-forge's pure-JS implementation
 * (e.g. 4096-bit: ~50ms vs several seconds).
 */
export async function generateRSAKeyPairWebCrypto(
  modulusLength: 2048 | 3072 | 4096
): Promise<{
  privateKeyPem: string;
  publicKeyPem: string;
}> {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-PSS',
      modulusLength,
      publicExponent: new Uint8Array([1, 0, 1]), // 65537
      hash: 'SHA-256',
    },
    true, // extractable
    ['sign', 'verify']
  );

  // Export private key as PKCS#8
  const privateKeyBuffer = await crypto.subtle.exportKey(
    'pkcs8',
    keyPair.privateKey
  );
  // Export public key as SPKI
  const publicKeyBuffer = await crypto.subtle.exportKey(
    'spki',
    keyPair.publicKey
  );

  const privateKeyPem = arrayBufferToPem(
    privateKeyBuffer,
    'PRIVATE KEY'
  );
  const publicKeyPem = arrayBufferToPem(publicKeyBuffer, 'PUBLIC KEY');

  return { privateKeyPem, publicKeyPem };
}

/**
 * Convert a Web Crypto ArrayBuffer to a PEM-encoded string.
 */
function arrayBufferToPem(buffer: ArrayBuffer, label: string): string {
  const bytes = new Uint8Array(buffer);
  const base64 = btoa(String.fromCharCode(...bytes));
  const lines = base64.match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

/**
 * Import a PEM-encoded private key into node-forge format.
 */
export function forgePrivateKeyFromPem(pem: string): forge.pki.rsa.PrivateKey {
  return forge.pki.privateKeyFromPem(pem) as forge.pki.rsa.PrivateKey;
}

/**
 * Import a PEM-encoded public key into node-forge format.
 */
export function forgePublicKeyFromPem(pem: string): forge.pki.rsa.PublicKey {
  return forge.pki.publicKeyFromPem(pem) as forge.pki.rsa.PublicKey;
}
