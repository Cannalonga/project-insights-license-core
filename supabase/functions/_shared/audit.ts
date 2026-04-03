import { getAdminClient } from "./admin.ts";

type AuditSeverity = "info" | "warning" | "critical";
type AuditSource = "admin" | "desktop_app" | "system";

type AuditEventInput = {
  eventType: string;
  source: AuditSource;
  severity: AuditSeverity;
  licenseId?: string | null;
  activationId?: string | null;
  details?: Record<string, unknown>;
};

export async function auditEvent(input: AuditEventInput): Promise<void> {
  const supabase = getAdminClient();
  const details = input.details ?? {};

  await supabase.from("license_events").insert({
    license_id: input.licenseId ?? null,
    activation_id: input.activationId ?? null,
    event_type: input.eventType,
    severity: input.severity,
    source: input.source,
    details,
  });
}

export async function auditEventSafe(input: AuditEventInput): Promise<void> {
  try {
    await auditEvent(input);
  } catch {
    // Audit must never break the licensing flow.
  }
}
