import { auditEventSafe } from "../_shared/audit.ts";
import { getAdminClient, requireAdminToken } from "../_shared/admin.ts";
import type { RevokeLicenseInput } from "../_shared/contracts.ts";
import { jsonResponse, optionsResponse } from "../_shared/response.ts";
import { isoNow } from "../_shared/security.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return optionsResponse(req);
  if (req.method !== "POST") {
    return jsonResponse(req, { success: false, code: "method_not_allowed", error: { message: "Use POST." } }, 405);
  }

  try {
    requireAdminToken(req);
  } catch {
    await auditEventSafe({
      eventType: "revoke_denied",
      severity: "warning",
      source: "admin",
      details: { reason: "unauthorized" },
    });
    return jsonResponse(req, { success: false, code: "unauthorized", error: { message: "Admin token required." } }, 401);
  }

  let payload: RevokeLicenseInput;
  try {
    payload = await req.json();
  } catch {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: { operation: "revoke-license", reason: "invalid_json" },
    });
    return jsonResponse(req, { success: false, code: "invalid_json", error: { message: "Invalid JSON body." } }, 400);
  }

  if ((!payload?.license_key && !payload?.license_id) || !payload?.reason || typeof payload.reason !== "string") {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: {
        operation: "revoke-license",
        reason: "invalid_request",
        has_license_id: Boolean(payload?.license_id),
        has_license_key: Boolean(payload?.license_key),
        has_reason: Boolean(payload?.reason),
      },
    });
    return jsonResponse(req, { success: false, code: "invalid_request", error: { message: "license_key or license_id and reason are required." } }, 400);
  }

  const supabase = getAdminClient();
  const now = isoNow();

  let licenseQuery = supabase.from("licenses").select("id, license_key, status, revoked_at, revocation_reason, current_activation_id").limit(1);
  if (payload.license_id) {
    licenseQuery = licenseQuery.eq("id", payload.license_id);
  } else {
    licenseQuery = licenseQuery.eq("license_key", payload.license_key as string);
  }

  const { data: license } = await licenseQuery.maybeSingle();

  if (!license) {
    await auditEventSafe({
      eventType: "revoke_denied",
      severity: "warning",
      source: "admin",
      details: {
        reason: "license_not_found",
        license_id: payload.license_id ?? null,
        license_key: payload.license_key ?? null,
      },
    });
    return jsonResponse(req, { success: false, code: "license_not_found", error: { message: "License was not found." } }, 404);
  }

  let activation = null;
  if (license.current_activation_id) {
    const { data } = await supabase.from("activations").select("id, status, machine_fingerprint").eq("id", license.current_activation_id).maybeSingle();
    activation = data;
  }

  if (!activation) {
    const { data } = await supabase.from("activations").select("id, status, machine_fingerprint").eq("license_id", license.id).eq("status", "active").maybeSingle();
    activation = data;
  }

  if (license.status === "revoked") {
    await auditEventSafe({
      licenseId: license.id,
      activationId: activation?.id ?? null,
      eventType: "license_revoke_idempotent",
      severity: "info",
      source: "admin",
      details: {
        license_key: license.license_key,
        reason: payload.reason,
        metadata: payload.metadata ?? {},
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "license_already_revoked",
      data: {
        license_id: license.id,
        license_key: license.license_key,
        license_status: "revoked",
        activation_status: activation?.status ?? null,
        revoked_at: license.revoked_at,
        reason: license.revocation_reason ?? payload.reason,
      },
    });
  }

  const previousActivationStatus = activation?.status ?? null;

  if (activation?.status === "active") {
    await supabase.from("activations").update({ status: "revoked", notes: payload.reason }).eq("id", activation.id);
    activation.status = "revoked";
  }

  await supabase.from("licenses").update({
    status: "revoked",
    revoked_at: now,
    revocation_reason: payload.reason,
    current_activation_id: null,
    last_validated_at: now,
  }).eq("id", license.id);

  await auditEventSafe({
    licenseId: license.id,
    activationId: activation?.id ?? null,
    eventType: "license_revoked",
    severity: "warning",
    source: "admin",
    details: {
      license_key: license.license_key,
      reason: payload.reason,
      metadata: payload.metadata ?? {},
      previous_activation_status: previousActivationStatus,
      resulting_activation_status: activation?.status ?? null,
    },
  });

  return jsonResponse(req, {
    success: true,
    code: "license_revoked",
    data: {
      license_id: license.id,
      license_key: license.license_key,
      license_status: "revoked",
      activation_status: activation?.status ?? null,
      revoked_at: now,
      reason: payload.reason,
    },
  });
});
