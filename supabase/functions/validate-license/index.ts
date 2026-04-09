import { auditEventSafe } from "../_shared/audit.ts";
import { getAdminClient, getOfflineTrustHours } from "../_shared/admin.ts";
import type { ValidateLicenseInput, ValidationState } from "../_shared/contracts.ts";
import { jsonResponse, optionsResponse } from "../_shared/response.ts";
import { addHours, isoNow } from "../_shared/security.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return optionsResponse(req);
  if (req.method !== "POST") {
    return jsonResponse(req, { success: false, code: "method_not_allowed", error: { message: "Use POST." } }, 405);
  }

  let payload: ValidateLicenseInput;
  try {
    payload = await req.json();
  } catch {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "desktop_app",
      details: { operation: "validate-license", reason: "invalid_json" },
    });
    return jsonResponse(req, { success: false, code: "invalid_json", error: { message: "Invalid JSON body." } }, 400);
  }

  if (!payload?.license_key || !payload?.machine_fingerprint) {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "desktop_app",
      details: {
        operation: "validate-license",
        reason: "invalid_request",
        has_license_key: Boolean(payload?.license_key),
        has_machine_fingerprint: Boolean(payload?.machine_fingerprint),
      },
    });
    return jsonResponse(req, { success: false, code: "invalid_request", error: { message: "license_key and machine_fingerprint are required." } }, 400);
  }

  const supabase = getAdminClient();
  const now = isoNow();
  const trustedUntil = addHours(now, getOfflineTrustHours());

  const { data: license } = await supabase
    .from("licenses")
    .select("id, license_key, status, expires_at")
    .eq("license_key", payload.license_key)
    .maybeSingle();

  let state: ValidationState = "invalid_license";
  let activation = null;
  let reason = "license_not_found";
  let licenseStatus = "invalid_license";

  if (license) {
    licenseStatus = license.status;

    if (license.expires_at && new Date(license.expires_at).getTime() < Date.now()) {
      state = "expired";
      reason = "expired";
      licenseStatus = "expired";
      await supabase.from("licenses").update({ status: "expired", last_validated_at: now }).eq("id", license.id);
    } else if (license.status === "revoked") {
      state = "revoked";
      reason = "revoked";
      licenseStatus = "revoked";
    } else if (license.status === "blocked") {
      state = "blocked";
      reason = "blocked";
      licenseStatus = "blocked";
    } else {
      const { data: activeActivation } = await supabase
        .from("activations")
        .select("id, machine_fingerprint, status, first_activated_at")
        .eq("license_id", license.id)
        .eq("status", "active")
        .maybeSingle();

      if (!activeActivation) {
        state = "invalid_license";
        reason = "not_activated";
      } else if (activeActivation.machine_fingerprint !== payload.machine_fingerprint) {
        state = "mismatch";
        reason = "machine_mismatch";
        activation = {
          activation_id: activeActivation.id,
          first_activated_at: activeActivation.first_activated_at,
        };
      } else {
        state = "valid";
        reason = "validated";
        licenseStatus = "active";
        activation = {
          activation_id: activeActivation.id,
          first_activated_at: activeActivation.first_activated_at,
        };

        await supabase.from("activations").update({
          last_validated_at: now,
          trusted_until: trustedUntil,
          next_validation_required_at: trustedUntil,
        }).eq("id", activeActivation.id);

        await supabase.from("licenses").update({
          status: "active",
          current_activation_id: activeActivation.id,
          last_validated_at: now,
        }).eq("id", license.id);
      }
    }
  }

  await auditEventSafe({
    licenseId: license?.id ?? null,
    activationId: activation?.activation_id ?? null,
    eventType: state === "valid" ? "validation_passed" : "validation_denied",
    severity: state === "valid" ? "info" : state === "mismatch" ? "warning" : "critical",
    source: "desktop_app",
    details: {
      license_key: payload.license_key,
      machine_fingerprint: payload.machine_fingerprint,
      validation_state: state,
      reason,
    },
  });

  return jsonResponse(req, {
    success: true,
    code: "license_validation_result",
    data: {
      state,
      reason,
      license_status: licenseStatus,
      expires_at: license?.expires_at ?? null,
      activation,
      trusted_until: state === "valid" ? trustedUntil : null,
      next_validation_required_at: state === "valid" ? trustedUntil : null,
    },
  }, state === "valid" ? 200 : state === "invalid_license" ? 404 : 200);
});
