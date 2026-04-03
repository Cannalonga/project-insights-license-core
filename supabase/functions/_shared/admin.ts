import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.8";

export function getAdminClient() {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

  if (!url || !key) {
    throw new Error("Missing Supabase admin environment variables");
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}

export function getOfflineTrustHours() {
  const raw = Deno.env.get("OFFLINE_TRUST_HOURS");
  const parsed = raw ? Number(raw) : 168;
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 168;
}

export function requireAdminToken(req: Request) {
  const expected = Deno.env.get("LICENSING_ADMIN_TOKEN");
  const received = req.headers.get("x-admin-token");

  if (!expected || !received || expected !== received) {
    throw new Error("Unauthorized admin request");
  }
}
