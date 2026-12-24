import {
  Database,
  FileText,
  Globe,
  KeyRound,
  ListChecks,
  Paperclip,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import type { ItemType } from "@arevei/client";

export type FieldKind = "text" | "secret" | "textarea" | "secretarea" | "number" | "select";

export interface FieldSpec {
  key: string;
  label: string;
  kind: FieldKind;
  options?: string[];
  mono?: boolean;
  generator?: boolean;
  placeholder?: string;
}

/** What each field is for, shown under it in the editor. Keyed by item type, then field. */
export const FIELD_HINTS: Record<string, Record<string, string>> = {
  login: {
    username: "The name or email you sign in with on that site.",
    password: "The password for that site. Use the wand to generate a strong one.",
  },
  authenticator: {
    issuer: "The service the codes are for, e.g. GitHub.",
    account: "The account on that service, usually your email or username.",
    secret: "The setup key the service shows next to its QR code. The 6-digit codes are made from it.",
    algorithm: "Leave as SHA1 unless the service says otherwise.",
    digits: "How long each code is. Almost always 6.",
    period: "How often the code changes. Almost always 30 seconds.",
  },
  recovery_codes: { service: "The service these backup codes belong to." },
  api_key: {
    service: "The product or API the key is for, e.g. Stripe.",
    key: "The key or token itself. Some services call it the key ID or public key.",
    secret: "The secret that goes with the key, if the service gives one.",
    environment: "Which environment the key works in, so the wrong one is not used by mistake.",
  },
  ssh_key: {
    public_key: "The part you put on servers (usually ends in .pub). Safe to show.",
    private_key: "The part that must stay secret. Paste the whole file, including the BEGIN and END lines.",
    passphrase: "The password that unlocks the private key, if it has one.",
    fingerprint: "A short identifier of the key, to check you have the right one.",
  },
  server: {
    host: "The server's address: a domain name or an IP.",
    port: "The port to connect on, e.g. 22 for SSH or 5432 for PostgreSQL.",
    username: "The user to connect as.",
    password: "That user's password.",
    database: "The database name, if this is a database server.",
    connection_string: "A complete connection URL, if you use one instead of the separate fields.",
  },
};

export interface TypeSpec {
  label: string;
  icon: LucideIcon;
  fields: FieldSpec[];
  defaults: Record<string, unknown>;
}

export const TYPES: Record<ItemType, TypeSpec> = {
  login: {
    label: "Login",
    icon: Globe,
    fields: [
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password", kind: "secret", generator: true },
    ],
    defaults: { username: "", password: "", urls: [{ url: "", match_mode: "domain" }], totp: null },
  },
  authenticator: {
    label: "Authenticator (2FA)",
    icon: ShieldCheck,
    fields: [
      { key: "issuer", label: "Issuer", kind: "text", placeholder: "e.g. GitHub" },
      { key: "account", label: "Account", kind: "text" },
      { key: "secret", label: "Secret key", kind: "secret", mono: true },
      { key: "algorithm", label: "Algorithm", kind: "select", options: ["SHA1", "SHA256", "SHA512"] },
      { key: "digits", label: "Digits", kind: "select", options: ["6", "7", "8"] },
      { key: "period", label: "Period (seconds)", kind: "number" },
    ],
    defaults: { issuer: "", account: "", secret: "", algorithm: "SHA1", digits: 6, period: 30 },
  },
  recovery_codes: {
    label: "Backup / recovery codes",
    icon: ListChecks,
    fields: [{ key: "service", label: "Service", kind: "text" }],
    defaults: { service: "", codes: [] },
  },
  api_key: {
    label: "API key / token",
    icon: KeyRound,
    fields: [
      { key: "service", label: "Service", kind: "text" },
      { key: "key", label: "Key / token", kind: "secret", mono: true },
      { key: "secret", label: "Secret", kind: "secret", mono: true },
      { key: "environment", label: "Environment", kind: "select", options: ["", "production", "staging", "development"] },
    ],
    defaults: { service: "", key: "", secret: "", environment: "" },
  },
  ssh_key: {
    label: "SSH key",
    icon: Terminal,
    fields: [
      { key: "public_key", label: "Public key", kind: "textarea", mono: true },
      { key: "private_key", label: "Private key", kind: "secretarea", mono: true },
      { key: "passphrase", label: "Passphrase", kind: "secret" },
      { key: "fingerprint", label: "Fingerprint", kind: "text", mono: true },
    ],
    defaults: { public_key: "", private_key: "", passphrase: "", fingerprint: "" },
  },
  server: {
    label: "Server / database",
    icon: Database,
    fields: [
      { key: "host", label: "Host", kind: "text", mono: true },
      { key: "port", label: "Port", kind: "number" },
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password", kind: "secret", generator: true },
      { key: "database", label: "Database", kind: "text" },
      { key: "connection_string", label: "Connection string", kind: "secret", mono: true },
    ],
    defaults: { host: "", port: null, username: "", password: "", database: "", connection_string: "" },
  },
  secure_note: { label: "Secure note", icon: FileText, fields: [], defaults: {} },
  document: { label: "File attachment", icon: Paperclip, fields: [], defaults: {} },
};

/**
 * File uploads can be switched off per build (VITE_DISABLE_UPLOADS=1) for a host whose server has
 * no lasting file storage: the hosted vault on Render's free plan loses files on every restart.
 * Files already attached stay listed and can be removed.
 */
export const UPLOADS_ENABLED = import.meta.env.VITE_DISABLE_UPLOADS !== "1";

const ALL_TYPES: ItemType[] = ["login", "authenticator", "recovery_codes", "api_key", "ssh_key", "server", "secure_note", "document"];
export const TYPE_ORDER: ItemType[] = UPLOADS_ENABLED ? ALL_TYPES : ALL_TYPES.filter((x) => x !== "document");

export function emptyItem(type: ItemType) {
  return {
    title: "",
    data: { type, ...structuredClone(TYPES[type].defaults) },
    notes: "",
    tags: [] as string[],
    custom_fields: [] as { name: string; value: string; kind: "text" | "hidden" | "url" | "date" }[],
    password_history: [],
    attachments: [],
    expires_at: null as string | null,
  };
}
