import { auditEventSafe } from "../_shared/audit.ts";
import { getAdminClient, requireAdminToken } from "../_shared/admin.ts";
import type { ReissueLicenseInput } from "../_shared/contracts.ts";
import { jsonResponse, optionsResponse } from "../_shared/response.ts";
import { isoNow } from "../_shared/security.ts";

const REISSUE_FUNCTION_REVISION = "2026-04-03-audit-failures";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return optionsResponse(req);
  if (req.method !== "POST") {
    return jsonResponse(req, { success: false, code: "method_not_allowed", error: { message: "Use POST." } }, 405);
  }

  try {
    requireAdminToken(req);
  } catch {
    await auditEventSafe({
      eventType: "reissue_denied",
      severity: "warning",
      source: "admin",
      details: { reason: "unauthorized" },
    });
    return jsonResponse(req, { success: false, code: "unauthorized", error: { message: "Admin token required." } }, 401);
  }

  let payload: ReissueLicenseInput;
  try {
    payload = await req.json();
  } catch {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: { operation: "reissue-license", reason: "invalid_json" },
    });
    return jsonResponse(req, { success: false, code: "invalid_json", error: { message: "Invalid JSON body." } }, 400);
  }

  if ((!payload?.license_key && !payload?.license_id) || !payload?.reason || typeof payload.reason !== "string") {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "admin",
      details: {
        operation: "reissue-license",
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
  void REISSUE_FUNCTION_REVISION;

  let licenseQuery = supabase.from("licenses").select("id, license_key, status, reissue_count, current_activation_id").limit(1);
  if (payload.license_id) {
    licenseQuery = licenseQuery.eq("id", payload.license_id);
  } else {
    licenseQuery = licenseQuery.eq("license_key", payload.license_key as string);
  }

  const { data: license } = await licenseQuery.maybeSingle();

  if (!license) {
    await auditEventSafe({
      eventType: "reissue_denied",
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

  if (["revoked", "blocked", "expired"].includes(license.status)) {
    await auditEventSafe({
      licenseId: license.id,
      eventType: "reissue_denied",
      severity: "warning",
      source: "admin",
      details: {
        license_key: license.license_key,
        reason: "license_not_reissuable",
        license_status: license.status,
      },
    });
    return jsonResponse(req, {
      success: false,
      code: "license_not_reissuable",
      error: { message: `License in status ${license.status} cannot be reissued.` },
    }, 409);
  }

  let activeActivation = null;
  if (license.current_activation_id) {
    const { data } = await supabase.from("activations").select("id, status, machine_fingerprint, first_activated_at").eq("id", license.current_activation_id).maybeSingle();
    activeActivation = data;
  }

  if (!activeActivation) {
    const { data } = await supabase.from("activations").select("id, status, machine_fingerprint, first_activated_at").eq("license_id", license.id).eq("status", "active").maybeSingle();
    activeActivation = data;
  }

  if (!activeActivation) {
    await supabase.from("licenses").update({ status: "issued", current_activation_id: null }).eq("id", license.id);

    await auditEventSafe({
      licenseId: license.id,
      eventType: "license_reissue_idempotent",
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
      code: "license_reissue_ready",
      data: {
        license_id: license.id,
        license_key: license.license_key,
        license_status: "issued",
        previous_activation_status: null,
        reissue_count: license.reissue_count,
        ready_for_new_activation: true,
      },
    });
  }

  await supabase.from("activations").update({ status: "replaced", notes: payload.reason }).eq("id", activeActivation.id);

  const updatedReissueCount = Number(license.reissue_count ?? 0) + 1;

  await supabase.from("licenses").update({
    status: "issued",
    current_activation_id: null,
    reissue_count: updatedReissueCount,
  }).eq("id", license.id);

  await auditEventSafe({
    licenseId: license.id,
    activationId: activeActivation.id,
    eventType: "machine_replaced",
    severity: "warning",
    source: "admin",
    details: {
      license_key: license.license_key,
      previous_machine_fingerprint: activeActivation.machine_fingerprint,
      reason: payload.reason,
      metadata: payload.metadata ?? {},
    },
  });

  await auditEventSafe({
    licenseId: license.id,
    activationId: activeActivation.id,
    eventType: "license_reissued",
    severity: "info",
    source: "admin",
    details: {
      license_key: license.license_key,
      reason: payload.reason,
      reissue_count: updatedReissueCount,
      metadata: payload.metadata ?? {},
    },
  });

  return jsonResponse(req, {
    success: true,
    code: "license_reissued",
    data: {
      license_id: license.id,
      license_key: license.license_key,
      license_status: "issued",
      previous_activation_status: "replaced",
      previous_activation_id: activeActivation.id,
      previous_machine_fingerprint: activeActivation.machine_fingerprint,
      reissue_count: updatedReissueCount,
      ready_for_new_activation: true,
      reissued_at: now,
    },
  });
});
