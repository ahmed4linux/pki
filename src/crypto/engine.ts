import forge from 'node-forge';
import {
  generateRSAKeyPairWebCrypto,
  forgePrivateKeyFromPem,
  forgePublicKeyFromPem,
} from './keygen';
import type { SanEntry } from '../types';

export interface CAKeyPair {
  keyPair: forge.pki.rsa.KeyPair;
  certificate: forge.pki.Certificate;
  pem: string;
}

export interface CrossSignedCA {
  rootCA: CAKeyPair;
  intermediateCA: CAKeyPair;
  caBundle: string;
}

export interface CertRequest {
  commonName: string;
  sans: SanEntry[];
  keySize: 2048 | 3072 | 4096;
  validityDays: number;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  state?: string;
  locality?: string;
}

export interface GeneratedCert {
  certificate: forge.pki.Certificate;
  keyPair: forge.pki.rsa.KeyPair;
  certPem: string;
  keyPem: string;
  chainPem: string;
  /** The actual SAN entries encoded in the certificate (may include auto-added CN). */
  sans: SanEntry[];
}

/* ─── CA Generation ─── */

export async function generateRootCA(
  keySize: 2048 | 3072 | 4096 = 4096
): Promise<CAKeyPair> {
  const { privateKeyPem, publicKeyPem } =
    await generateRSAKeyPairWebCrypto(keySize);
  const privateKey = forgePrivateKeyFromPem(privateKeyPem);
  const publicKey = forgePublicKeyFromPem(publicKeyPem);

  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = serialNumber();
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 20);

  const attrs = [
    { name: 'commonName', value: 'Enterprise Root CA' },
    { name: 'countryName', value: 'US' },
    { name: 'organizationName', value: 'Enterprise PKI' },
  ];

  cert.setSubject(attrs);
  cert.setIssuer(attrs);

  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
  ]);

  cert.sign(privateKey, forge.md.sha256.create());

  return {
    keyPair: { privateKey, publicKey },
    certificate: cert,
    pem: forge.pki.certificateToPem(cert),
  };
}

export async function generateIntermediateCA(
  rootCA: CAKeyPair,
  keySize: 2048 | 3072 | 4096 = 4096
): Promise<CAKeyPair> {
  const { privateKeyPem, publicKeyPem } =
    await generateRSAKeyPairWebCrypto(keySize);
  const privateKey = forgePrivateKeyFromPem(privateKeyPem);
  const publicKey = forgePublicKeyFromPem(publicKeyPem);

  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = serialNumber();
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 10);

  cert.setSubject([
    { name: 'commonName', value: 'Enterprise Intermediate CA' },
    { name: 'countryName', value: 'US' },
    { name: 'organizationName', value: 'Enterprise PKI' },
  ]);

  cert.setIssuer(rootCA.certificate.subject.attributes);

  cert.setExtensions([
    { name: 'basicConstraints', cA: true, pathLenConstraint: 0, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: true },
  ]);

  cert.sign(rootCA.keyPair.privateKey, forge.md.sha256.create());

  return {
    keyPair: { privateKey, publicKey },
    certificate: cert,
    pem: forge.pki.certificateToPem(cert),
  };
}

export async function generateCrossSignedCA(): Promise<CrossSignedCA> {
  const rootCA = await generateRootCA(4096);
  const intermediateCA = await generateIntermediateCA(rootCA, 4096);
  const caBundle = rootCA.pem + intermediateCA.pem;
  return { rootCA, intermediateCA, caBundle };
}

/* ─── End-User Certificate Signing ─── */

export async function signCertificate(
  ca: CrossSignedCA,
  request: CertRequest
): Promise<GeneratedCert> {
  const { privateKeyPem, publicKeyPem } = await generateRSAKeyPairWebCrypto(
    request.keySize
  );
  const privateKey = forgePrivateKeyFromPem(privateKeyPem);
  const publicKey = forgePublicKeyFromPem(publicKeyPem);

  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = serialNumber();
  cert.validity.notBefore = new Date();
  const notAfter = new Date();
  notAfter.setDate(notAfter.getDate() + request.validityDays);
  cert.validity.notAfter = notAfter;

  const subjectAttrs: { name: string; value: string }[] = [
    { name: 'commonName', value: request.commonName },
  ];
  if (request.organization)
    subjectAttrs.push({ name: 'organizationName', value: request.organization });
  if (request.organizationalUnit)
    subjectAttrs.push({ name: 'organizationalUnitName', value: request.organizationalUnit });
  if (request.country)
    subjectAttrs.push({ name: 'countryName', value: request.country });
  if (request.state)
    subjectAttrs.push({ name: 'stateOrProvinceName', value: request.state });
  if (request.locality)
    subjectAttrs.push({ name: 'localityName', value: request.locality });

  cert.setSubject(subjectAttrs);
  cert.setIssuer(ca.intermediateCA.certificate.subject.attributes);

  const extensions: any[] = [
    { name: 'basicConstraints', cA: false, critical: true },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', serverAuth: true, clientAuth: true },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: true },
  ];

  // Build SAN extension manually — node-forge's altNames encoder cannot handle
  // otherName (type 0) correctly because it creates a non-constructed [0] tag
  // instead of the required SEQUENCE { OID, [0] EXPLICIT ANY }.
  // By providing a pre-built ASN.1 `value`, _fillMissingExtensionFields returns
  // early and uses our structure as-is.
  //
  // When no SANs are provided, auto-add the CN as a DNS SAN entry.
  // Modern browsers (Chrome 58+, Firefox 48+) ignore the CN field entirely
  // and require at least one DNS SAN for the certificate to be trusted.
  const sans =
    request.sans.length > 0
      ? request.sans
      : [{ value: request.commonName, type: 'dns' as const }];

  extensions.push({
    name: 'subjectAltName',
    value: buildSanExtensionAsn1(sans),
    critical: false,
  });

  cert.setExtensions(extensions);
  cert.sign(ca.intermediateCA.keyPair.privateKey, forge.md.sha256.create());

  const certPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(privateKey);
  const chainPem = certPem + ca.intermediateCA.pem + ca.rootCA.pem;

  return {
    certificate: cert,
    keyPair: { privateKey, publicKey },
    certPem,
    keyPem,
    chainPem,
    sans,
  };
}

/* ─── Manual SAN Extension Builder ───
 *
 * Builds a GeneralNames SEQUENCE with correct ASN.1 encoding for every
 * RFC 5280 GeneralName type.  This bypasses node-forge's built-in
 * subjectAltName encoder which does not support otherName (type 0).
 *
 *   GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
 *
 *   GeneralName ::= CHOICE {
 *        otherName              [0] IMPLICIT OtherName,
 *        rfc822Name             [1] IMPLICIT IA5String,
 *        dNSName                [2] IMPLICIT IA5String,
 *        x400Address            [3] IMPLICIT ORAddress,
 *        directoryName          [4] IMPLICIT Name,
 *        ediPartyName           [5] IMPLICIT EDIPartyName,
 *        uniformResourceIdentifier [6] IMPLICIT IA5String,
 *        iPAddress              [7] IMPLICIT OCTET STRING,
 *        registeredID           [8] IMPLICIT OBJECT IDENTIFIER }
 *
 *   OtherName ::= SEQUENCE {
 *        type-id    OBJECT IDENTIFIER,
 *        value      [0] EXPLICIT ANY DEFINED BY type-id }
 */

function buildSanExtensionAsn1(sans: SanEntry[]): forge.asn1.Asn1 {
  const generalNames: forge.asn1.Asn1[] = [];

  for (const san of sans) {
    switch (san.type) {
      case 'dns':
        // [2] IMPLICIT IA5String
        generalNames.push(
          forge.asn1.create(
            forge.asn1.Class.CONTEXT_SPECIFIC,
            2,
            false,
            san.value
          )
        );
        break;

      case 'email':
        // [1] IMPLICIT IA5String (rfc822Name)
        generalNames.push(
          forge.asn1.create(
            forge.asn1.Class.CONTEXT_SPECIFIC,
            1,
            false,
            san.value
          )
        );
        break;

      case 'uri':
        // [6] IMPLICIT IA5String (uniformResourceIdentifier)
        generalNames.push(
          forge.asn1.create(
            forge.asn1.Class.CONTEXT_SPECIFIC,
            6,
            false,
            san.value
          )
        );
        break;

      case 'ipv4':
      case 'ipv6': {
        // [7] IMPLICIT OCTET STRING
        // bytesFromIP exists at runtime but is missing from @types/node-forge
        const ipBytes = (forge.util as any).bytesFromIP(san.value);
        if (ipBytes === null) {
          throw new Error(`Invalid IP address: ${san.value}`);
        }
        generalNames.push(
          forge.asn1.create(
            forge.asn1.Class.CONTEXT_SPECIFIC,
            7,
            false,
            ipBytes
          )
        );
        break;
      }

      case 'registeredID': {
        // [8] IMPLICIT OBJECT IDENTIFIER
        const oidBytes = forge.asn1.oidToDer(san.value).getBytes();
        generalNames.push(
          forge.asn1.create(
            forge.asn1.Class.CONTEXT_SPECIFIC,
            8,
            false,
            oidBytes
          )
        );
        break;
      }

      case 'upn': {
        // [0] IMPLICIT SEQUENCE {
        //   OID  (1.3.6.1.4.1.311.20.2.3 — Microsoft UPN),
        //   [0] EXPLICIT UTF8String (value)
        // }
        generalNames.push(buildOtherNameAsn1('1.3.6.1.4.1.311.20.2.3', san.value));
        break;
      }

      case 'otherName': {
        // [0] IMPLICIT SEQUENCE {
        //   OID  (user-specified),
        //   [0] EXPLICIT UTF8String (value)
        // }
        const oid = san.oid || '1.2.3.4';
        generalNames.push(buildOtherNameAsn1(oid, san.value));
        break;
      }
    }
  }

  // GeneralNames ::= SEQUENCE OF GeneralName
  return forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SEQUENCE,
    true,
    generalNames
  );
}

/**
 * Build the ASN.1 structure for an otherName GeneralName entry.
 *
 *   otherName [0] IMPLICIT OtherName
 *   OtherName ::= SEQUENCE {
 *       type-id    OBJECT IDENTIFIER,
 *       value      [0] EXPLICIT ANY DEFINED BY type-id }
 *
 * We encode the value as a UTF8String wrapped in [0] EXPLICIT, which is
 * the most common encoding for UPN and custom otherName values.
 */
function buildOtherNameAsn1(oid: string, value: string): forge.asn1.Asn1 {
  return forge.asn1.create(
    forge.asn1.Class.CONTEXT_SPECIFIC,
    0,
    true, // constructed — it's a SEQUENCE
    [
      // type-id: OBJECT IDENTIFIER
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.OID,
        false,
        forge.asn1.oidToDer(oid).getBytes()
      ),
      // value: [0] EXPLICIT UTF8String
      forge.asn1.create(
        forge.asn1.Class.CONTEXT_SPECIFIC,
        0,
        true, // constructed — EXPLICIT wrapper
        [
          forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.UTF8,
            false,
            forge.util.encodeUtf8(value)
          ),
        ]
      ),
    ]
  );
}

/* ─── SAN Type Detection & Parsing ─── */

const PATTERNS = {
  explicitUri: /^URI:/i,
  explicitEmail: /^EMAIL:/i,
  explicitUpn: /^UPN:/i,
  explicitOtherName: /^OTHERNAME:/i,
  explicitDns: /^DNS:/i,
  explicitRegisteredId: /^REGISTEREDID:/i,
  uri: /^https?:\/\/.+$/i,
  ipv4: /^(\d{1,3}\.){3}\d{1,3}$/,
  ipv6: /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/,
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  upn: /^[^\s@]+@[^\s@]+$/,
  otherName: /^[\d.]+:.+$/,
  registeredID: /^\d+(\.\d+)+$/,
};

export function detectSanType(value: string): import('../types').SanType {
  const trimmed = value.trim();

  if (PATTERNS.explicitUri.test(trimmed)) return 'uri';
  if (PATTERNS.explicitEmail.test(trimmed)) return 'email';
  if (PATTERNS.explicitUpn.test(trimmed)) return 'upn';
  if (PATTERNS.explicitOtherName.test(trimmed)) return 'otherName';
  if (PATTERNS.explicitDns.test(trimmed)) return 'dns';
  if (PATTERNS.explicitRegisteredId.test(trimmed)) return 'registeredID';

  if (PATTERNS.uri.test(trimmed)) return 'uri';
  if (PATTERNS.ipv4.test(trimmed)) return 'ipv4';
  if (PATTERNS.ipv6.test(trimmed)) return 'ipv6';
  if (PATTERNS.email.test(trimmed)) return 'email';
  if (PATTERNS.upn.test(trimmed)) return 'upn';
  if (PATTERNS.otherName.test(trimmed)) return 'otherName';
  if (PATTERNS.registeredID.test(trimmed)) return 'registeredID';

  return 'dns';
}

export function parseSanEntry(raw: string): import('../types').SanEntry {
  const trimmed = raw.trim();
  const type = detectSanType(trimmed);

  let value = trimmed;
  let oid: string | undefined;

  if (PATTERNS.explicitUri.test(value)) {
    value = value.replace(PATTERNS.explicitUri, '');
  } else if (PATTERNS.explicitEmail.test(value)) {
    value = value.replace(PATTERNS.explicitEmail, '');
  } else if (PATTERNS.explicitUpn.test(value)) {
    value = value.replace(PATTERNS.explicitUpn, '');
  } else if (PATTERNS.explicitOtherName.test(value)) {
    const match = value.match(/^OTHERNAME:([\d.]+):(.+)$/i);
    if (match) {
      oid = match[1];
      value = match[2];
    } else {
      value = value.replace(PATTERNS.explicitOtherName, '');
    }
  } else if (PATTERNS.explicitDns.test(value)) {
    value = value.replace(PATTERNS.explicitDns, '');
  } else if (PATTERNS.explicitRegisteredId.test(value)) {
    value = value.replace(PATTERNS.explicitRegisteredId, '');
  } else if (PATTERNS.otherName.test(value) && type === 'otherName') {
    const colonIdx = value.indexOf(':');
    if (colonIdx > 0) {
      oid = value.substring(0, colonIdx);
      value = value.substring(colonIdx + 1);
    }
  }

  return { value: value.trim(), type, oid };
}

export function getSanPrefix(type: import('../types').SanType, oid?: string): string {
  switch (type) {
    case 'dns': return 'DNS:';
    case 'email': return 'email:';
    case 'uri': return 'URI:';
    case 'ipv4':
    case 'ipv6': return 'IP:';
    case 'upn': return 'otherName:1.3.6.1.4.1.311.20.2.3;';
    case 'otherName': return `otherName:${oid || 'unknown'};`;
    case 'registeredID': return 'registeredID:';
    default: return 'DNS:';
  }
}

export function getSanLabel(type: import('../types').SanType): string {
  switch (type) {
    case 'dns': return 'DNS';
    case 'email': return 'Email';
    case 'uri': return 'URI';
    case 'ipv4': return 'IPv4';
    case 'ipv6': return 'IPv6';
    case 'upn': return 'UPN';
    case 'otherName': return 'OtherName';
    case 'registeredID': return 'RegID';
    default: return 'DNS';
  }
}

export function getSanDisplayString(entry: import('../types').SanEntry): string {
  const prefix = getSanPrefix(entry.type, entry.oid);
  return `${prefix}${entry.value}`;
}

function serialNumber(): string {
  const bytes = forge.random.getBytesSync(16);
  const hex = forge.util.bytesToHex(bytes);
  return '0' + hex.slice(1);
}
