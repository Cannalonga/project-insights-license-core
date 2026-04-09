import { auditEventSafe } from "../_shared/audit.ts";
import { getAdminClient, requireAdminToken } from "../_shared/admin.ts";
import type { IssueLicenseInput } from "../_shared/contracts.ts";
import { jsonResponse, optionsResponse } from "../_shared/response.ts";
import { generateLicenseKey, isoNow } from "../_shared/security.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return optionsResponse(req);
  if (req.method !== "POST") {
    return jsonResponse(req, { success: false, code: "method_not_allowed", error: { message: "Use POST." } }, 405);
  }

  try {
    requireAdminToken(req);
  } catch {
    await auditEventSafe({
      eventType: "issue_denied",
      severity: "warning",
      source: "admin",
      details: { reason: "unauthorized" },
    });
    return jsonResponse(req, { success: false, code: "unauthorized", error: { message: "Admin token required." } }, 401);
  }

  let payload: IssueLicenseInput;
  try {
    payload = await req.json();
  } catch {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: { operation: "issue-license", reason: "invalid_json" },
    });
    return jsonResponse(req, { success: false, code: "invalid_json", error: { message: "Invalid JSON body." } }, 400);
  }

  if (!payload?.plan || typeof payload.plan !== "string") {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: { operation: "issue-license", reason: "invalid_plan" },
    });
    return jsonResponse(req, { success: false, code: "invalid_plan", error: { message: "Plan is required." } }, 400);
  }

  const supabase = getAdminClient();
  const licenseKey = generateLicenseKey();
  const issuedAt = isoNow();

  const { data: license, error: licenseError } = await supabase
    .from("licenses")
    .insert({
      license_key: licenseKey,
      status: "issued",
      plan: payload.plan,
      customer_name: payload.customer_name ?? null,
      customer_email: payload.customer_email ?? null,
      issued_at: issuedAt,
      expires_at: payload.expires_at ?? null,
      max_activations: 1,
      metadata: payload.metadata ?? {},
    })
    .select("id, license_key, status, issued_at, expires_at")
    .single();

  if (licenseError || !license) {
    await auditEventSafe({
      eventType: "issue_denied",
      severity: "critical",
      source: "admin",
      details: { reason: "license_issue_failed", plan: payload.plan },
    });
    return jsonResponse(req, { success: false, code: "license_issue_failed", error: { message: "Could not create license." } }, 500);
  }

  await auditEventSafe({
    licenseId: license.id,
    eventType: "license_issued",
    severity: "info",
    source: "admin",
    details: {
      license_key: license.license_key,
      plan: payload.plan,
      issued_at: issuedAt,
    },
  });

  return jsonResponse(req, {
    success: true,
    code: "license_issued",
    data: {
      license_id: license.id,
      license_key: license.license_key,
      status: license.status,
      issued_at: license.issued_at,
      expires_at: license.expires_at,
    },
  });
});
