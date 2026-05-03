export type SanType =
  | 'dns'
  | 'email'
  | 'uri'
  | 'ipv4'
  | 'ipv6'
  | 'upn'
  | 'otherName'
  | 'registeredID';

export interface SanEntry {
  value: string;
  type: SanType;
  /** OID for custom OtherName SANs (ignored for other types) */
  oid?: string;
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
  certPem: string;
  keyPem: string;
  chainPem: string;
  serialNumber: string;
  notBefore: Date;
  notAfter: Date;
  subject: string;
  issuer: string;
  /** The actual SAN entries encoded in the certificate (may include auto-added CN). */
  sans: SanEntry[];
  keySize: number;
  signatureAlgorithm: string;
}

export interface CAState {
  rootCA: {
    subject: string;
    notBefore: Date;
    notAfter: Date;
    fingerprint: string;
  };
  intermediateCA: {
    subject: string;
    notBefore: Date;
    notAfter: Date;
    fingerprint: string;
  };
  caBundle: string;
  ready: boolean;
}
