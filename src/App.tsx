import { useState, useEffect, useCallback, useRef } from 'react';
import forge from 'node-forge';

/* ─── Pill Radio Component ─── */
function PillRadio({
  options,
  value,
  onChange,
  name,
}: {
  options: { value: string; label: string; sublabel?: string }[];
  value: string;
  onChange: (value: string) => void;
  name: string;
}) {
  const totalOptions = options.length;
  const activeIndex = options.findIndex((o) => o.value === value);

  return (
    <div
      className="pill-radio-container"
      style={{ '--total-options': totalOptions } as React.CSSProperties}
    >
      {options.map((opt) => (
        <div key={opt.value}>
          <input
            type="radio"
            name={name}
            id={`${name}-${opt.value}`}
            value={opt.value}
            checked={value === opt.value}
            onChange={() => onChange(opt.value)}
          />
          <label htmlFor={`${name}-${opt.value}`}>
            {opt.label}
          </label>
        </div>
      ))}
      <div
        className="pill-indicator"
        style={{
          transform: `translateX(${activeIndex * 100}%)`,
        }}
      />
    </div>
  );
}
import {
  generateCrossSignedCA,
  signCertificate,
  detectSanType,
  parseSanEntry,
  getSanPrefix,
  getSanLabel,
  type CrossSignedCA,
  type CertRequest as EngineCertRequest,
} from './crypto/engine';
import type { CAState, GeneratedCert, SanEntry, SanType } from './types';
import {
  Shield,
  ShieldCheck,
  Download,
  FileText,
  Key,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Eye,
  EyeOff,
  ChevronDown,
  ChevronUp,
  Plus,
  X,
  Loader2,
  Lock,
  Globe,
  Clock,
  Hash,
  Info,
  Terminal,
  BadgeCheck,
  ArrowRight,
  ShieldAlert,
  Network,
  Monitor,
  Cpu,
  Mail,
  Link as LinkIcon,
  User,
  Tag,
  Fingerprint,
} from 'lucide-react';

/* ─── helpers ─── */
function downloadFile(content: string, filename: string) {
  const blob = new Blob([content], { type: 'application/x-pem-file' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function copyToClipboard(text: string) {
  navigator.clipboard.writeText(text);
}

function formatFingerprint(hex: string) {
  return hex.match(/.{2}/g)?.join(':') ?? hex;
}

function formatDate(d: Date) {
  return d.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function getSubjectString(
  attrs: forge.pki.Certificate['subject']['attributes']
) {
  return attrs.map((a) => `${a.shortName || a.name}=${a.value}`).join(', ');
}

function getFingerprint(cert: forge.pki.Certificate) {
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const md = forge.md.sha256.create();
  md.update(der);
  return md.digest().toHex();
}

/* ─── SAN type → icon mapping ─── */
function getSanIcon(type: SanType) {
  switch (type) {
    case 'dns':
      return Globe;
    case 'email':
      return Mail;
    case 'uri':
      return LinkIcon;
    case 'ipv4':
      return Monitor;
    case 'ipv6':
      return Network;
    case 'upn':
      return User;
    case 'otherName':
      return Tag;
    case 'registeredID':
      return Fingerprint;
  }
}

/* ─── SAN type → color classes ─── */
function getSanColorClasses(type: SanType) {
  switch (type) {
    case 'dns':
      return 'border-emerald-500/30 text-emerald-300 bg-emerald-500/5';
    case 'email':
      return 'border-sky-500/30 text-sky-300 bg-sky-500/5';
    case 'uri':
      return 'border-violet-500/30 text-violet-300 bg-violet-500/5';
    case 'ipv4':
      return 'border-orange-500/30 text-orange-300 bg-orange-500/5';
    case 'ipv6':
      return 'border-indigo-500/30 text-indigo-300 bg-indigo-500/5';
    case 'upn':
      return 'border-rose-500/30 text-rose-300 bg-rose-500/5';
    case 'otherName':
      return 'border-amber-500/30 text-amber-300 bg-amber-500/5';
    case 'registeredID':
      return 'border-cyan-500/30 text-cyan-300 bg-cyan-500/5';
  }
}

function getSanDotColor(type: SanType) {
  switch (type) {
    case 'dns':
      return 'bg-emerald-400';
    case 'email':
      return 'bg-sky-400';
    case 'uri':
      return 'bg-violet-400';
    case 'ipv4':
      return 'bg-orange-400';
    case 'ipv6':
      return 'bg-indigo-400';
    case 'upn':
      return 'bg-rose-400';
    case 'otherName':
      return 'bg-amber-400';
    case 'registeredID':
      return 'bg-cyan-400';
  }
}

/* ─── SAN type selector dropdown ─── */
const ALL_SAN_TYPES: { type: SanType; label: string; desc: string }[] = [
  { type: 'dns', label: 'DNS Name', desc: 'dNSName [2]' },
  { type: 'email', label: 'Email (RFC 822)', desc: 'rfc822Name [1]' },
  { type: 'uri', label: 'URI', desc: 'uniformResourceIdentifier [6]' },
  { type: 'ipv4', label: 'IPv4 Address', desc: 'iPAddress [7]' },
  { type: 'ipv6', label: 'IPv6 Address', desc: 'iPAddress [7]' },
  { type: 'upn', label: 'UPN', desc: 'otherName [0] MS OID' },
  { type: 'otherName', label: 'Custom OtherName', desc: 'otherName [0]' },
  { type: 'registeredID', label: 'Registered ID', desc: 'registeredID [8]' },
];

function SanTypeSelector({
  currentType,
  onChange,
}: {
  currentType: SanType;
  onChange: (type: SanType) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className={`inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[10px] font-semibold uppercase tracking-wider border transition-colors ${getSanColorClasses(currentType)}`}
      >
        <span className={`w-1.5 h-1.5 rounded-full ${getSanDotColor(currentType)}`} />
        {getSanLabel(currentType)}
        <ChevronDown className="w-3 h-3 opacity-60" />
      </button>

      {open && (
        <div className="absolute top-full left-0 mt-2 bg-[#0d0d12] border border-white/10 rounded-xl shadow-2xl shadow-black/50 z-50 py-2 min-w-[220px]">
          {ALL_SAN_TYPES.map((opt) => (
            <button
              key={opt.type}
              type="button"
              onClick={() => {
                onChange(opt.type);
                setOpen(false);
              }}
              className={`w-full text-left px-4 py-2.5 text-xs flex items-center gap-3 transition-colors ${
                opt.type === currentType
                  ? 'bg-white/[0.08] text-white'
                  : 'text-white/50 hover:text-white hover:bg-white/[0.03]'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${getSanDotColor(opt.type)}`}
              />
              <div className="flex-1">
                <div className="font-medium">{opt.label}</div>
                <div className="text-[10px] text-white/40">{opt.desc}</div>
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/* ─── CA Info Panel ─── */
function CAInfoPanel({ ca }: { ca: CAState }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center justify-between p-5 text-left hover:bg-white/[0.03] transition-colors"
      >
        <div className="flex items-center gap-4">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">
              Certificate Authority — Ready
            </p>
            <p className="text-xs text-white/40 mt-0.5">
              Root CA → Intermediate CA (Cross-Signed)
            </p>
          </div>
        </div>
        {open ? (
          <ChevronUp className="w-5 h-5 text-white/40" />
        ) : (
          <ChevronDown className="w-5 h-5 text-white/40" />
        )}
      </button>

      {open && (
        <div className="px-5 pb-5 space-y-4 border-t border-white/5 pt-4">
          {/* Root CA */}
          <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
            <div className="flex items-center gap-2 mb-3">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              <span className="text-xs font-semibold text-orange-300 uppercase tracking-wider">
                Root CA
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <span className="text-white/40">Subject: </span>
                <span className="text-white/80">{ca.rootCA.subject}</span>
              </div>
              <div>
                <span className="text-white/40">Valid: </span>
                <span className="text-white/80">
                  {formatDate(ca.rootCA.notBefore)} →{' '}
                  {formatDate(ca.rootCA.notAfter)}
                </span>
              </div>
              <div className="sm:col-span-2">
                <span className="text-white/40">SHA-256 Fingerprint: </span>
                <span className="text-white/60 font-mono text-[10px]">
                  {formatFingerprint(ca.rootCA.fingerprint)}
                </span>
              </div>
            </div>
          </div>

          {/* Intermediate CA */}
          <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
            <div className="flex items-center gap-2 mb-3">
              <Shield className="w-4 h-4 text-emerald-400" />
              <span className="text-xs font-semibold text-emerald-300 uppercase tracking-wider">
                Intermediate CA
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <span className="text-white/40">Subject: </span>
                <span className="text-white/80">
                  {ca.intermediateCA.subject}
                </span>
              </div>
              <div>
                <span className="text-white/40">Valid: </span>
                <span className="text-white/80">
                  {formatDate(ca.intermediateCA.notBefore)} →{' '}
                  {formatDate(ca.intermediateCA.notAfter)}
                </span>
              </div>
              <div className="sm:col-span-2">
                <span className="text-white/40">SHA-256 Fingerprint: </span>
                <span className="text-white/60 font-mono text-[10px]">
                  {formatFingerprint(ca.intermediateCA.fingerprint)}
                </span>
              </div>
            </div>
          </div>

          {/* Download CA Bundle */}
          <button
            onClick={() => downloadFile(ca.caBundle, 'ca-bundle.pem')}
            className="btn-secondary w-full py-3"
          >
            <Download className="w-4 h-4 inline mr-2" />
            Download CA Bundle (Root + Intermediate)
          </button>
        </div>
      )}
    </div>
  );
}

/* ─── SAN Input ─── */
function SANInput({
  sans,
  onChange,
}: {
  sans: SanEntry[];
  onChange: (sans: SanEntry[]) => void;
}) {
  const [input, setInput] = useState('');
  const [otherNameOid, setOtherNameOid] = useState('');

  function splitValues(raw: string): string[] {
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  const add = () => {
    const raw = input.trim();
    if (!raw) return;

    const values = splitValues(raw);

    if (values.length === 1) {
      const entry = parseSanEntry(values[0]);
      if (entry.type === 'otherName' && !entry.oid && otherNameOid.trim()) {
        entry.oid = otherNameOid.trim();
      }
      const isDup = sans.some(
        (s) => s.value === entry.value && s.type === entry.type && s.oid === entry.oid
      );
      if (!isDup) {
        onChange([...sans, entry]);
      }
    } else {
      const newEntries: SanEntry[] = [];
      for (const val of values) {
        const entry = parseSanEntry(val);
        const all = [...sans, ...newEntries];
        const isDup = all.some(
          (s) => s.value === entry.value && s.type === entry.type && s.oid === entry.oid
        );
        if (!isDup) {
          newEntries.push(entry);
        }
      }
      if (newEntries.length > 0) {
        onChange([...sans, ...newEntries]);
      }
    }

    setInput('');
    setOtherNameOid('');
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData('text');
    const values = splitValues(pasted);

    if (values.length > 1) {
      e.preventDefault();
      const newEntries: SanEntry[] = [];
      for (const val of values) {
        const entry = parseSanEntry(val);
        const all = [...sans, ...newEntries];
        const isDup = all.some(
          (s) => s.value === entry.value && s.type === entry.type && s.oid === entry.oid
        );
        if (!isDup) {
          newEntries.push(entry);
        }
      }
      if (newEntries.length > 0) {
        onChange([...sans, ...newEntries]);
      }
    }
  };

  const remove = (idx: number) => {
    onChange(sans.filter((_, i) => i !== idx));
  };

  const updateType = (idx: number, newType: SanType) => {
    const updated = [...sans];
    updated[idx] = { ...updated[idx], type: newType };
    onChange(updated);
  };

  const updateOid = (idx: number, newOid: string) => {
    const updated = [...sans];
    updated[idx] = { ...updated[idx], oid: newOid };
    onChange(updated);
  };

  const trimmedInput = input.trim();
  const inputValues = splitValues(trimmedInput);
  const isMultiValue = inputValues.length > 1;
  const detectedType = trimmedInput && !isMultiValue ? detectSanType(trimmedInput) : null;
  const isOtherNameInput = detectedType === 'otherName';

  return (
    <div>
      <label className="block text-sm font-medium text-white/70 mb-2">
        Subject Alternative Names (SANs)
      </label>

      <div className="flex gap-3">
        <div className="flex-1 relative">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && add()}
            onPaste={handlePaste}
            placeholder="e.g. example.com, 192.168.1.1, https://api.example.com"
            className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors pr-32"
          />
          {isMultiValue && trimmedInput && (
            <span className="absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none">
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-semibold uppercase tracking-wider border border-white/10 bg-white/[0.05] text-white/70">
                <span className="w-1.5 h-1.5 rounded-full bg-current" />
                {inputValues.length} detected
              </span>
            </span>
          )}
          {detectedType && !isMultiValue && (
            <span className="absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-semibold uppercase tracking-wider border ${getSanColorClasses(detectedType)}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${getSanDotColor(detectedType)}`} />
                {getSanLabel(detectedType)}
              </span>
            </span>
          )}
        </div>
        <button
          onClick={add}
          disabled={!input.trim()}
          className="gradient-btn flex items-center gap-2"
        >
          <Plus className="w-4 h-4" />
          Add
        </button>
      </div>

      {isOtherNameInput && (
        <div className="mt-3 flex items-center gap-3">
          <Tag className="w-4 h-4 text-amber-400 shrink-0" />
          <input
            type="text"
            value={otherNameOid}
            onChange={(e) => setOtherNameOid(e.target.value)}
            placeholder="OID (e.g. 1.3.6.1.4.1.311.20.2.3 for UPN)"
            className="flex-1 px-4 py-2.5 rounded-xl border border-amber-500/20 bg-white/[0.02] text-xs text-white placeholder-white/40 focus:outline-none focus:border-amber-500/50 focus:ring-1 focus:ring-amber-500/20"
          />
        </div>
      )}

      {isMultiValue && trimmedInput && (
        <div className="mt-3 flex flex-wrap gap-2">
          {inputValues.map((val, i) => {
            const t = detectSanType(val);
            const Icon = getSanIcon(t);
            const prefix = getSanPrefix(t);
            return (
              <span
                key={i}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-mono ${getSanColorClasses(t)}`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span className="opacity-50">{prefix}</span>
                {val}
              </span>
            );
          })}
        </div>
      )}

      <p className="text-[11px] text-white/40 mt-3">
        Supports comma-separated values. Auto-detected:{' '}
        <code className="text-emerald-400/70">hostname</code> → DNS,{' '}
        <code className="text-orange-400/70">192.168.1.1</code> → IPv4,{' '}
        <code className="text-sky-400/70">user@example.com</code> → Email,{' '}
        <code className="text-violet-400/70">https://…</code> → URI
      </p>

      {sans.length > 0 && (
        <div className="space-y-2 mt-4">
          {sans.map((san, i) => {
            const Icon = getSanIcon(san.type);
            const prefix = getSanPrefix(san.type, san.oid);

            return (
              <div
                key={i}
                className={`flex items-center gap-3 px-4 py-3 rounded-xl border text-xs font-mono ${getSanColorClasses(san.type)}`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <SanTypeSelector
                  currentType={san.type}
                  onChange={(t) => updateType(i, t)}
                />
                <span className="flex-1 truncate">
                  <span className="opacity-40">{prefix}</span>
                  {san.value}
                </span>
                {san.type === 'otherName' && (
                  <input
                    type="text"
                    value={san.oid || ''}
                    onChange={(e) => updateOid(i, e.target.value)}
                    placeholder="OID"
                    className="w-36 px-2.5 py-1.5 rounded-lg border border-amber-500/20 bg-white/[0.02] text-[10px] text-amber-300 placeholder-amber-500/40 focus:outline-none focus:ring-1 focus:ring-amber-500/20"
                    onClick={(e) => e.stopPropagation()}
                  />
                )}
                <button
                  type="button"
                  onClick={() => remove(i)}
                  className="btn-icon shrink-0"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/* ─── Certificate Result ─── */
function CertificateResult({
  cert,
  onReset,
}: {
  cert: GeneratedCert;
  onReset: () => void;
}) {
  const [showKey, setShowKey] = useState(false);
  const [activeTab, setActiveTab] = useState<
    'overview' | 'cert' | 'key' | 'chain'
  >('overview');

  return (
    <div className="space-y-6">
      {/* Success Banner */}
      <div className="rounded-2xl border border-emerald-500/20 bg-emerald-500/5 backdrop-blur-xl p-5 flex items-start gap-4">
        <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
        </div>
        <div>
          <h3 className="text-emerald-300 font-semibold">
            Certificate Successfully Generated
          </h3>
          <p className="text-emerald-400/70 text-sm mt-1">
            Your cross-signed certificate has been created and is ready for
            download. The CA private keys remain securely in memory.
          </p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1.5 p-1.5 rounded-xl border border-white/5 bg-white/[0.02]">
        {(
          [
            { id: 'overview', label: 'Overview', icon: Info },
            { id: 'cert', label: 'Certificate', icon: FileText },
            { id: 'key', label: 'Private Key', icon: Key },
            { id: 'chain', label: 'Chain PEM', icon: Layers },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`btn-tab ${activeTab === tab.id ? 'active' : ''}`}
            >
              <Icon className="w-4 h-4" />
              <span className="hidden sm:inline">{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-6 space-y-5">
          {/* Serial & Algorithm */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <Hash className="w-4 h-4 text-white/40" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Serial Number
                </span>
              </div>
              <p className="text-xs font-mono text-white/80 break-all">
                {cert.serialNumber}
              </p>
            </div>
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <Cpu className="w-4 h-4 text-white/40" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Algorithm
                </span>
              </div>
              <p className="text-xs font-mono text-white/80">
                {cert.signatureAlgorithm}
              </p>
            </div>
          </div>

          {/* Key Size & Validity */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <Lock className="w-4 h-4 text-white/40" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Key Size
                </span>
              </div>
              <p className="text-xs font-mono text-white/80">
                RSA {cert.keySize}-bit
              </p>
            </div>
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <Clock className="w-4 h-4 text-white/40" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Validity
                </span>
              </div>
              <p className="text-xs font-mono text-white/80">
                {formatDate(cert.notBefore)} → {formatDate(cert.notAfter)}
              </p>
            </div>
          </div>

          {/* Subject & Issuer */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <BadgeCheck className="w-4 h-4 text-emerald-400" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Subject
                </span>
              </div>
              <p className="text-xs font-mono text-emerald-300 break-all">
                {cert.subject}
              </p>
            </div>
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center gap-2 mb-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                  Issuer
                </span>
              </div>
              <p className="text-xs font-mono text-emerald-300 break-all">
                {cert.issuer}
              </p>
            </div>
          </div>

          {/* SANs */}
          {cert.sans.length > 0 && (
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-white/40" />
                  <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                    Subject Alternative Names
                  </span>
                </div>
                {cert.sans.length === 1 &&
                  cert.sans[0].type === 'dns' &&
                  cert.subject.includes(`CN=${cert.sans[0].value}`) && (
                    <span className="text-[10px] text-white/40 italic">
                      Auto-added from CN
                    </span>
                  )}
              </div>
              <div className="space-y-2">
                {cert.sans.map((san, i) => {
                  const Icon = getSanIcon(san.type);
                  return (
                    <div
                      key={i}
                      className={`flex items-center gap-2.5 px-3 py-2.5 rounded-xl border text-xs font-mono ${getSanColorClasses(san.type)}`}
                    >
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span>
                        <span className="opacity-40">
                          {getSanPrefix(san.type, san.oid)}
                        </span>
                        {san.value}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Chain Diagram */}
          <div className="rounded-xl border border-white/5 bg-white/[0.02] p-4">
            <div className="flex items-center gap-2 mb-4">
              <Layers className="w-4 h-4 text-white/40" />
              <span className="text-[10px] uppercase tracking-wider text-white/50 font-semibold">
                Trust Chain
              </span>
            </div>
            <div className="flex flex-col sm:flex-row items-center gap-3 text-xs">
              <div className="flex items-center gap-2.5 px-4 py-2.5 rounded-xl border border-orange-500/20 bg-orange-500/5">
                <ShieldAlert className="w-4 h-4 text-orange-400" />
                <span className="text-orange-300 font-medium">Root CA</span>
              </div>
              <ArrowRight className="w-4 h-4 text-white/30 rotate-90 sm:rotate-0" />
              <div className="flex items-center gap-2.5 px-4 py-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5">
                <Shield className="w-4 h-4 text-emerald-400" />
                <span className="text-emerald-300 font-medium">
                  Intermediate CA
                </span>
              </div>
              <ArrowRight className="w-4 h-4 text-white/30 rotate-90 sm:rotate-0" />
              <div className="flex items-center gap-2.5 px-4 py-2.5 rounded-xl border border-cyan-500/20 bg-cyan-500/5">
                <BadgeCheck className="w-4 h-4 text-cyan-400" />
                <span className="text-cyan-300 font-medium">
                  {cert.subject.split(',')[0]}
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'cert' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
                <FileText className="w-4 h-4 text-emerald-400" />
              </div>
              <span className="text-sm font-medium text-white">
                End-Entity Certificate
              </span>
            </div>
            <button
              onClick={() => copyToClipboard(cert.certPem)}
              className="btn-secondary text-xs py-2"
            >
              <Copy className="w-3.5 h-3.5 inline mr-1.5" />
              Copy
            </button>
          </div>
          <div className="rounded-xl border border-white/5 bg-[#0a0a0f] overflow-hidden">
            <pre className="p-4 text-xs font-mono text-emerald-400/80 overflow-x-auto max-h-96 overflow-y-auto">
              {cert.certPem}
            </pre>
          </div>
        </div>
      )}

      {activeTab === 'key' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-amber-500/10 border border-amber-500/20 flex items-center justify-center">
                <Key className="w-4 h-4 text-amber-400" />
              </div>
              <span className="text-sm font-medium text-white">
                RSA Private Key
              </span>
            </div>
            <button
              onClick={() => setShowKey(!showKey)}
              className="btn-secondary text-xs py-2"
            >
              {showKey ? (
                <EyeOff className="w-3.5 h-3.5 inline mr-1.5" />
              ) : (
                <Eye className="w-3.5 h-3.5 inline mr-1.5" />
              )}
              {showKey ? 'Hide' : 'Show'}
            </button>
          </div>
          <div className="rounded-xl border border-white/5 bg-[#0a0a0f] overflow-hidden">
            <pre className="p-4 text-xs font-mono text-amber-400/80 overflow-x-auto max-h-96 overflow-y-auto">
              {showKey ? cert.keyPem : '•'.repeat(64)}
            </pre>
          </div>
          <div className="flex gap-3">
            <button
              onClick={() => copyToClipboard(cert.keyPem)}
              className="btn-secondary text-xs"
            >
              <Copy className="w-3.5 h-3.5 inline mr-1.5" />
              Copy
            </button>
            <button
              onClick={() =>
                downloadFile(
                  cert.keyPem,
                  `${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.key`
                )
              }
              className="btn-secondary text-xs"
            >
              <Download className="w-3.5 h-3.5 inline mr-1.5" />
              Download
            </button>
          </div>
        </div>
      )}

      {activeTab === 'chain' && (
        <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-violet-500/10 border border-violet-500/20 flex items-center justify-center">
                <Layers className="w-4 h-4 text-violet-400" />
              </div>
              <span className="text-sm font-medium text-white">
                Full Certificate Chain
              </span>
            </div>
            <button
              onClick={() => copyToClipboard(cert.chainPem)}
              className="btn-secondary text-xs py-2"
            >
              <Copy className="w-3.5 h-3.5 inline mr-1.5" />
              Copy
            </button>
          </div>
          <div className="rounded-xl border border-white/5 bg-[#0a0a0f] overflow-hidden">
            <pre className="p-4 text-xs font-mono text-violet-400/80 overflow-x-auto max-h-96 overflow-y-auto">
              {cert.chainPem}
            </pre>
          </div>
        </div>
      )}

      {/* Download Actions */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <button
          onClick={() =>
            downloadFile(
              cert.certPem,
              `${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.crt`
            )
          }
          className="btn-download"
        >
          <Download className="w-4 h-4" style={{ color: '#10b981' }} />
          <div className="text-left">
            <div className="font-medium">Certificate</div>
            <div className="text-[10px] text-white/40">.crt / .pem</div>
          </div>
        </button>
        <button
          onClick={() =>
            downloadFile(
              cert.keyPem,
              `${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.key`
            )
          }
          className="btn-download"
        >
          <Download className="w-4 h-4" style={{ color: '#f59e0b' }} />
          <div className="text-left">
            <div className="font-medium">Private Key</div>
            <div className="text-[10px] text-white/40">.key</div>
          </div>
        </button>
        <button
          onClick={() => downloadFile(cert.chainPem, 'full-chain.pem')}
          className="btn-download"
        >
          <Download className="w-4 h-4" style={{ color: '#8b5cf6' }} />
          <div className="text-left">
            <div className="font-medium">Full Chain</div>
            <div className="text-[10px] text-white/40">.pem</div>
          </div>
        </button>
      </div>

      {/* Reset */}
      <button
        onClick={onReset}
        className="btn-secondary w-full flex items-center justify-center gap-2.5 py-3.5"
      >
        <ShieldCheck className="w-4 h-4" />
        Generate Another Certificate
      </button>
    </div>
  );
}

/* ─── OpenSSL Verification Guide ─── */
function OpenSSLGuide({ cert }: { cert: GeneratedCert }) {
  const [open, setOpen] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const commands = [
    {
      label: 'Verify certificate against CA bundle',
      cmd: `openssl verify -CAfile ca-bundle.pem ${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.crt`,
    },
    {
      label: 'View certificate details',
      cmd: `openssl x509 -in ${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.crt -text -noout`,
    },
    {
      label: 'Check SANs',
      cmd: `openssl x509 -in ${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.crt -noout -ext subjectAltName`,
    },
    {
      label: 'Verify private key matches certificate',
      cmd: `diff <(openssl x509 -in ${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.crt -noout -modulus) <(openssl rsa -in ${cert.subject.split('=')[1]?.split(',')[0] || 'cert'}.key -noout -modulus)`,
    },
  ];

  const copyCmd = (cmd: string) => {
    copyToClipboard(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 2000);
  };

  return (
    <details className="group" open={open}>
      <summary
        onClick={() => setOpen(!open)}
        className="flex items-center gap-4 cursor-pointer rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-5 hover:bg-white/[0.03] transition-colors list-none"
      >
        <div className="w-10 h-10 rounded-xl bg-white/[0.05] border border-white/5 flex items-center justify-center">
          <Terminal className="w-5 h-5 text-white/50 group-open:text-emerald-400 transition-colors" />
        </div>
        <div className="flex-1">
          <p className="text-sm font-medium text-white">
            OpenSSL Verification Guide
          </p>
          <p className="text-xs text-white/40 mt-0.5">
            Commands to verify your generated certificate
          </p>
        </div>
        <ChevronDown className="w-5 h-5 text-white/40 group-open:rotate-180 transition-transform" />
      </summary>

      {open && (
        <div className="mt-4 space-y-3">
          {commands.map((c, i) => (
            <div
              key={i}
              className="rounded-xl border border-white/5 bg-white/[0.02] overflow-hidden"
            >
              <div className="flex items-center justify-between px-4 py-3 border-b border-white/5">
                <span className="text-xs font-medium text-white/60">
                  {c.label}
                </span>
                <button
                  onClick={() => copyCmd(c.cmd)}
                  className="btn-secondary text-[10px] py-1.5 px-3"
                >
                  {copiedCmd === c.cmd ? (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5 inline mr-1 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5 inline mr-1" />
                      Copy
                    </>
                  )}
                </button>
              </div>
              <pre className="px-4 py-3 text-xs font-mono text-white/70 overflow-x-auto">
                {c.cmd}
              </pre>
            </div>
          ))}
        </div>
      )}
    </details>
  );
}

/* ─── Main App ─── */
export default function App() {
  const [caState, setCaState] = useState<CAState | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [generatedCert, setGeneratedCert] = useState<GeneratedCert | null>(
    null
  );

  const [commonName, setCommonName] = useState('');
  const [sans, setSans] = useState<SanEntry[]>([]);
  const [keySize, setKeySize] = useState<2048 | 3072 | 4096>(2048);
  const [validityDays, setValidityDays] = useState(365);
  const [organization, setOrganization] = useState('');
  const [organizationalUnit, setOrganizationalUnit] = useState('');
  const [country, setCountry] = useState('');
  const [state, setState] = useState('');
  const [locality, setLocality] = useState('');

  const caRef = useRef<CrossSignedCA | null>(null);

  useEffect(() => {
    let cancelled = false;

    const init = async () => {
      const ca = await generateCrossSignedCA();
      if (cancelled) return;

      caRef.current = ca;

      const rootFp = getFingerprint(ca.rootCA.certificate);
      const interFp = getFingerprint(ca.intermediateCA.certificate);

      setCaState({
        rootCA: {
          subject: getSubjectString(ca.rootCA.certificate.subject.attributes),
          notBefore: ca.rootCA.certificate.validity.notBefore,
          notAfter: ca.rootCA.certificate.validity.notAfter,
          fingerprint: rootFp,
        },
        intermediateCA: {
          subject: getSubjectString(
            ca.intermediateCA.certificate.subject.attributes
          ),
          notBefore: ca.intermediateCA.certificate.validity.notBefore,
          notAfter: ca.intermediateCA.certificate.validity.notAfter,
          fingerprint: interFp,
        },
        caBundle: ca.caBundle,
        ready: true,
      });
    };

    init();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSubmit = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (!caRef.current) return;
      
      // Require either CN or at least one DNS/IP SAN
      const hasValidInput = commonName.trim() || sans.some(s => 
        s.type === 'dns' || s.type === 'ipv4' || s.type === 'ipv6'
      );
      if (!hasValidInput) return;

      setIsGenerating(true);

      try {
        const request: EngineCertRequest = {
          commonName: commonName.trim() || 'certificate',
          sans,
          keySize,
          validityDays,
          organization: organization.trim() || undefined,
          organizationalUnit: organizationalUnit.trim() || undefined,
          country: country.trim() || undefined,
          state: state.trim() || undefined,
          locality: locality.trim() || undefined,
        };

        const result = await signCertificate(caRef.current!, request);

        const cert = result.certificate;
        const generated: GeneratedCert = {
          certPem: result.certPem,
          keyPem: result.keyPem,
          chainPem: result.chainPem,
          serialNumber: cert.serialNumber,
          notBefore: cert.validity.notBefore,
          notAfter: cert.validity.notAfter,
          subject: getSubjectString(cert.subject.attributes),
          issuer: getSubjectString(cert.issuer.attributes),
          sans: result.sans,
          keySize,
          signatureAlgorithm: 'sha256WithRSAEncryption',
        };

        setGeneratedCert(generated);
      } finally {
        setIsGenerating(false);
      }
    },
    [
      commonName,
      sans,
      keySize,
      validityDays,
      organization,
      organizationalUnit,
      country,
      state,
      locality,
    ]
  );

  const handleReset = () => {
    setGeneratedCert(null);
    setCommonName('');
    setSans([]);
    setKeySize(2048);
    setValidityDays(365);
    setOrganization('');
    setOrganizationalUnit('');
    setCountry('');
    setState('');
    setLocality('');
  };

  if (!caState) {
    return (
      <div className="min-h-screen bg-[#0a0a0f] flex items-center justify-center">
        <div className="flex items-center gap-4 text-white/50">
          <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
          <span className="text-sm">Initializing PKI infrastructure…</span>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#0a0a0f]">
      {/* Top glow effect */}
      <div className="fixed top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-emerald-500/50 to-transparent" />
      <div className="fixed inset-0 bg-gradient-to-b from-emerald-950/5 via-transparent to-transparent pointer-events-none" />

      {/* Header */}
      <header className="border-b border-white/5 bg-[#0d0d12]/80 backdrop-blur-xl sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-emerald-400 to-emerald-600 flex items-center justify-center shadow-lg shadow-emerald-500/20">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-white">
                Enterprise PKI Manager
              </h1>
              <p className="text-xs text-white/40">
                Cross-Signed Certificate Authority
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2.5 px-3 py-2 rounded-xl border border-emerald-500/20 bg-emerald-500/5">
            <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="text-xs text-emerald-400 font-medium">
              CA Active
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl mx-auto px-6 py-8 space-y-6">
        {/* CA Info */}
        <CAInfoPanel ca={caState} />

        {!generatedCert ? (
          <>
            {/* Certificate Request Form */}
            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="rounded-2xl border border-white/5 bg-white/[0.02] backdrop-blur-xl p-6">
                <div className="flex items-center gap-4 mb-6">
                  <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
                    <BadgeCheck className="w-5 h-5 text-emerald-400" />
                  </div>
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Certificate Request
                    </h2>
                    <p className="text-xs text-white/40 mt-0.5">
                      Configure the parameters for your end-entity certificate
                    </p>
                  </div>
                </div>

                <div className="space-y-6">
                  {/* Common Name */}
                  <div>
                    <label className="block text-sm font-medium text-white/70 mb-2">
                      Common Name (CN){' '}
                      <span className="text-white/40">(optional if SANs provided)</span>
                    </label>
                    <input
                      type="text"
                      value={commonName}
                      onChange={(e) => setCommonName(e.target.value)}
                      placeholder="e.g. www.example.com (optional)"
                      className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                    />
                  </div>

                  {/* SANs */}
                  <SANInput sans={sans} onChange={setSans} />

                  {/* Key Size & Validity */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
                    <div>
                      <label className="block text-sm font-medium text-white/70 mb-3">
                        Key Size
                      </label>
                      <PillRadio
                        name="keySize"
                        value={String(keySize)}
                        onChange={(v) => setKeySize(Number(v) as 2048 | 3072 | 4096)}
                        options={[
                          { value: '2048', label: '2048-bit' },
                          { value: '3072', label: '3072-bit' },
                          { value: '4096', label: '4096-bit' },
                        ]}
                      />
                    </div>

                    <div>
                      <label className="block text-sm font-medium text-white/70 mb-3">
                        Validity Period
                      </label>
                      <PillRadio
                        name="validity"
                        value={String(validityDays)}
                        onChange={(v) => setValidityDays(Number(v))}
                        options={[
                          { value: '90', label: '90d' },
                          { value: '180', label: '180d' },
                          { value: '365', label: '1yr' },
                          { value: '730', label: '2yr' },
                          { value: '1825', label: '5yr' },
                        ]}
                      />
                      <div className="mt-5">
                        <input
                          type="range"
                          min="1"
                          max="3650"
                          value={validityDays}
                          onChange={(e) =>
                            setValidityDays(Number(e.target.value))
                          }
                          className="w-full accent-emerald-500"
                        />
                        <div className="flex justify-between text-[10px] text-white/40 mt-2">
                          <span>1 day</span>
                          <span className="text-emerald-400 font-medium">
                            {validityDays} days
                          </span>
                          <span>10 yrs</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Optional Fields */}
                  <details className="group">
                    <summary className="flex items-center gap-2 cursor-pointer text-sm text-white/50 hover:text-white/70 transition-colors">
                      <ChevronDown className="w-4 h-4 group-open:rotate-90 transition-transform" />
                      Optional Subject Fields
                    </summary>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mt-4 pt-4 border-t border-white/5">
                      <div>
                        <label className="block text-sm font-medium text-white/70 mb-2">
                          Organization (O)
                        </label>
                        <input
                          type="text"
                          value={organization}
                          onChange={(e) => setOrganization(e.target.value)}
                          placeholder="e.g. Acme Corp"
                          className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                        />
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-white/70 mb-2">
                          Organizational Unit (OU)
                        </label>
                        <input
                          type="text"
                          value={organizationalUnit}
                          onChange={(e) =>
                            setOrganizationalUnit(e.target.value)
                          }
                          placeholder="e.g. Engineering"
                          className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                        />
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-white/70 mb-2">
                          Country (C)
                        </label>
                        <input
                          type="text"
                          value={country}
                          onChange={(e) => setCountry(e.target.value)}
                          placeholder="e.g. US"
                          maxLength={2}
                          className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                        />
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-white/70 mb-2">
                          State / Province (ST)
                        </label>
                        <input
                          type="text"
                          value={state}
                          onChange={(e) => setState(e.target.value)}
                          placeholder="e.g. California"
                          className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <label className="block text-sm font-medium text-white/70 mb-2">
                          Locality / City (L)
                        </label>
                        <input
                          type="text"
                          value={locality}
                          onChange={(e) => setLocality(e.target.value)}
                          placeholder="e.g. San Francisco"
                          className="w-full px-4 py-3 rounded-xl border border-white/5 bg-white/[0.02] text-sm text-white placeholder-white/40 focus:outline-none focus:border-emerald-500/50 focus:ring-1 focus:ring-emerald-500/20 transition-colors"
                        />
                      </div>
                    </div>
                  </details>
                </div>
              </div>

              {/* Security Notice */}
              <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/5 backdrop-blur-xl p-5 flex items-start gap-4">
                <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center shrink-0">
                  <AlertTriangle className="w-5 h-5 text-cyan-400" />
                </div>
                <div>
                  <p className="text-sm font-medium text-cyan-300">
                    Security Notice
                  </p>
                  <p className="text-xs text-cyan-400/70 mt-1">
                    CA private keys are generated in-memory and never exposed to
                    the browser or network. All cryptographic operations happen
                    locally in your browser. The generated end-entity private key
                    will be available for download — store it securely.
                  </p>
                </div>
              </div>

              {/* Submit */}
              <button
                type="submit"
                disabled={isGenerating || (!commonName.trim() && sans.length === 0)}
                className="gradient-btn w-full flex items-center justify-center gap-3 py-4 text-base"
              >
                {isGenerating ? (
                  <>
                    <Loader2 className="w-5 h-5 animate-spin" />
                    Generating Certificate…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-5 h-5" />
                    Generate & Sign Certificate
                  </>
                )}
              </button>
            </form>
          </>
        ) : (
          <>
            <CertificateResult cert={generatedCert} onReset={handleReset} />
            <OpenSSLGuide cert={generatedCert} />
          </>
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-white/5 mt-12">
        <div className="max-w-7xl mx-auto px-6 py-6 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 text-white/40 text-xs">
            <Lock className="w-3.5 h-3.5" />
            <span>
              All operations performed locally — no data leaves your browser
            </span>
          </div>
          <div className="flex items-center gap-4 text-xs text-white/30">
            <span>Web Crypto API</span>
            <span>•</span>
            <span>node-forge</span>
            <span>•</span>
            <span>X.509 v3</span>
            <span>•</span>
            <span>SHA-256</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
