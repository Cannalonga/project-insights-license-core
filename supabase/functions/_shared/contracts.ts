export type LicenseStatus = "issued" | "active" | "revoked" | "expired" | "blocked";
export type ActivationStatus = "active" | "revoked" | "replaced" | "blocked";
export type ValidationState = "valid" | "revoked" | "expired" | "blocked" | "mismatch" | "invalid_license";

export type IssueLicenseInput = {
  plan: string;
  expires_at?: string | null;
  customer_name?: string | null;
  customer_email?: string | null;
  metadata?: Record<string, unknown> | null;
};

export type ActivateLicenseInput = {
  license_key: string;
  machine_fingerprint: string;
  machine_label?: string | null;
  app_version?: string | null;
  os_name?: string | null;
  os_version?: string | null;
};

export type ValidateLicenseInput = {
  license_key: string;
  machine_fingerprint: string;
};

export type RevokeLicenseInput = {
  license_key?: string | null;
  license_id?: string | null;
  reason: string;
  metadata?: Record<string, unknown> | null;
};

export type ReissueLicenseInput = {
  license_key?: string | null;
  license_id?: string | null;
  reason: string;
  metadata?: Record<string, unknown> | null;
};
