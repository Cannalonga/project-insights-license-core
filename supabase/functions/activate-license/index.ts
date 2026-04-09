import { auditEventSafe } from "../_shared/audit.ts";
import { getAdminClient, getOfflineTrustHours } from "../_shared/admin.ts";
import type { ActivateLicenseInput } from "../_shared/contracts.ts";
import { jsonResponse, optionsResponse } from "../_shared/response.ts";
import { addHours, generateActivationToken, isoNow, sha256Hex } from "../_shared/security.ts";

const RATE_LIMIT_WINDOW_MINUTES = 5;
const RATE_LIMIT_MAX_ATTEMPTS = 10;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return optionsResponse(req);
  if (req.method !== "POST") {
    return jsonResponse(req, { success: false, code: "method_not_allowed", error: { message: "Use POST." } }, 405);
  }

  let payload: ActivateLicenseInput;
  try {
    payload = await req.json();
  } catch {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "desktop_app",
      details: { operation: "activate-license", reason: "invalid_json" },
    });
    return jsonResponse(req, { success: false, code: "invalid_json", error: { message: "Invalid JSON body." } }, 400);
  }

  if (!payload?.license_key || !payload?.machine_fingerprint) {
    await auditEventSafe({
      eventType: "request_invalid",
      severity: "warning",
      source: "desktop_app",
      details: {
        operation: "activate-license",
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

  const recentAttemptsSince = new Date(Date.now() - RATE_LIMIT_WINDOW_MINUTES * 60 * 1000).toISOString();
  const { count: recentAttempts } = await supabase
    .from("license_events")
    .select("id", { count: "exact", head: true })
    .gte("occurred_at", recentAttemptsSince)
    .eq("source", "desktop_app")
    .or(`details->>license_key.eq.${payload.license_key},details->>machine_fingerprint.eq.${payload.machine_fingerprint}`);

  if ((recentAttempts ?? 0) >= RATE_LIMIT_MAX_ATTEMPTS) {
    await auditEventSafe({
      eventType: "activation_rate_limited",
      severity: "warning",
      source: "desktop_app",
      details: {
        license_key: payload.license_key,
        machine_fingerprint: payload.machine_fingerprint,
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_denied",
      data: { approved: false, reason: "rate_limited", license_status: "invalid_license", expires_at: null },
    }, 429);
  }

  const { data: license } = await supabase
    .from("licenses")
    .select("id, license_key, status, expires_at, current_activation_id, max_activations")
    .eq("license_key", payload.license_key)
    .maybeSingle();

  if (!license) {
    await auditEventSafe({
      eventType: "activation_denied",
      severity: "warning",
      source: "desktop_app",
      details: {
        license_key: payload.license_key,
        machine_fingerprint: payload.machine_fingerprint,
        reason: "invalid_license",
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_denied",
      data: { approved: false, reason: "invalid_license", license_status: "invalid_license", expires_at: null },
    }, 404);
  }

  if (license.expires_at && new Date(license.expires_at).getTime() < Date.now()) {
    await supabase.from("licenses").update({ status: "expired", last_validated_at: now }).eq("id", license.id);

    await auditEventSafe({
      licenseId: license.id,
      eventType: "activation_denied",
      severity: "warning",
      source: "desktop_app",
      details: {
        license_key: license.license_key,
        machine_fingerprint: payload.machine_fingerprint,
        reason: "expired",
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_denied",
      data: { approved: false, reason: "expired", license_status: "expired", expires_at: license.expires_at },
    });
  }

  if (["revoked", "blocked"].includes(license.status)) {
    await auditEventSafe({
      licenseId: license.id,
      eventType: "activation_denied",
      severity: "warning",
      source: "desktop_app",
      details: {
        license_key: license.license_key,
        machine_fingerprint: payload.machine_fingerprint,
        reason: license.status,
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_denied",
      data: { approved: false, reason: license.status, license_status: license.status },
    });
  }

  const { data: activeActivation } = await supabase
    .from("activations")
    .select("id, machine_fingerprint, status, trusted_until, next_validation_required_at, first_activated_at")
    .eq("license_id", license.id)
    .eq("status", "active")
    .maybeSingle();

  if (!activeActivation) {
    const activationToken = generateActivationToken();
    const activationTokenHash = await sha256Hex(activationToken);

    const { data: createdActivation, error: activationError } = await supabase
      .from("activations")
      .insert({
        license_id: license.id,
        machine_fingerprint: payload.machine_fingerprint,
        machine_label: payload.machine_label ?? null,
        app_version: payload.app_version ?? null,
        os_name: payload.os_name ?? null,
        os_version: payload.os_version ?? null,
        activation_token_hash: activationTokenHash,
        trusted_until: trustedUntil,
        next_validation_required_at: trustedUntil,
        first_activated_at: now,
        last_validated_at: now,
        status: "active",
      })
      .select("id, machine_fingerprint, trusted_until, next_validation_required_at, first_activated_at")
      .single();

    if (activationError || !createdActivation) {
      await auditEventSafe({
        licenseId: license.id,
        eventType: "activation_failed",
        severity: "critical",
        source: "desktop_app",
        details: {
          license_key: license.license_key,
          machine_fingerprint: payload.machine_fingerprint,
          reason: "activation_insert_failed",
        },
      });
      return jsonResponse(req, { success: false, code: "activation_failed", error: { message: "Could not create activation." } }, 500);
    }

    await supabase.from("licenses").update({ status: "active", current_activation_id: createdActivation.id, last_validated_at: now }).eq("id", license.id);

    await auditEventSafe({
      licenseId: license.id,
      activationId: createdActivation.id,
      eventType: "activation_approved",
      severity: "info",
      source: "desktop_app",
      details: {
        license_key: license.license_key,
        machine_fingerprint: payload.machine_fingerprint,
        app_version: payload.app_version ?? null,
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_approved",
      data: {
        approved: true,
        reason: "first_activation",
        license_status: "active",
        expires_at: license.expires_at,
        activation: {
          activation_id: createdActivation.id,
          machine_fingerprint: createdActivation.machine_fingerprint,
          first_activated_at: createdActivation.first_activated_at,
        },
        activation_token: activationToken,
        trusted_until: createdActivation.trusted_until,
        next_validation_required_at: createdActivation.next_validation_required_at,
      },
    });
  }

  if (activeActivation.machine_fingerprint === payload.machine_fingerprint) {
    const activationToken = generateActivationToken();
    const activationTokenHash = await sha256Hex(activationToken);

    await supabase.from("activations").update({
      activation_token_hash: activationTokenHash,
      last_validated_at: now,
      trusted_until: trustedUntil,
      next_validation_required_at: trustedUntil,
      machine_label: payload.machine_label ?? null,
      app_version: payload.app_version ?? null,
      os_name: payload.os_name ?? null,
      os_version: payload.os_version ?? null,
    }).eq("id", activeActivation.id);

    await supabase.from("licenses").update({ status: "active", current_activation_id: activeActivation.id, last_validated_at: now }).eq("id", license.id);

    await auditEventSafe({
      licenseId: license.id,
      activationId: activeActivation.id,
      eventType: "activation_idempotent",
      severity: "info",
      source: "desktop_app",
      details: {
        license_key: license.license_key,
        machine_fingerprint: payload.machine_fingerprint,
      },
    });

    return jsonResponse(req, {
      success: true,
      code: "activation_approved",
      data: {
        approved: true,
        reason: "already_active_same_machine",
        license_status: "active",
        expires_at: license.expires_at,
        activation: {
          activation_id: activeActivation.id,
          machine_fingerprint: activeActivation.machine_fingerprint,
          first_activated_at: activeActivation.first_activated_at,
        },
        activation_token: activationToken,
        trusted_until: trustedUntil,
        next_validation_required_at: trustedUntil,
      },
    });
  }

  await auditEventSafe({
    licenseId: license.id,
    activationId: activeActivation.id,
    eventType: "activation_denied",
    severity: "warning",
    source: "desktop_app",
    details: {
      license_key: license.license_key,
      machine_fingerprint: payload.machine_fingerprint,
      reason: "license_already_bound",
    },
  });

  await auditEventSafe({
    licenseId: license.id,
    activationId: activeActivation.id,
    eventType: "suspicious_attempt",
    severity: "warning",
    source: "desktop_app",
    details: {
      license_key: license.license_key,
      machine_fingerprint: payload.machine_fingerprint,
      bound_machine_fingerprint: activeActivation.machine_fingerprint,
      reason: "different_machine_for_active_license",
    },
  });

  return jsonResponse(req, {
    success: true,
    code: "activation_denied",
    data: { approved: false, reason: "license_already_bound", license_status: "active", expires_at: license.expires_at },
  }, 409);
});
