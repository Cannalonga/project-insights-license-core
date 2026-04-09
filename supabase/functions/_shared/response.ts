export type ApiSuccess<T> = {
  success: true;
  code: string;
  data: T;
};

export type ApiFailure = {
  success: false;
  code: string;
  error: {
    message: string;
  };
};

const DEFAULT_ALLOWED_ORIGINS = [
  "http://localhost:1510",
  "http://127.0.0.1:1510",
  "http://localhost:1420",
  "http://127.0.0.1:1420",
  "tauri://localhost",
  "http://tauri.localhost",
  "https://tauri.localhost",
] as const;

function getAllowedOrigins() {
  const configured = Deno.env.get("LICENSING_ALLOWED_ORIGINS")?.trim();
  if (!configured) {
    return [...DEFAULT_ALLOWED_ORIGINS];
  }

  return configured
    .split(",")
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
}

function resolveAllowedOrigin(req: Request) {
  const origin = req.headers.get("origin");
  if (!origin) {
    return null;
  }

  return getAllowedOrigins().includes(origin) ? origin : null;
}

function buildCorsHeaders(req: Request) {
  const allowedOrigin = resolveAllowedOrigin(req);

  return {
    ...(allowedOrigin ? { "Access-Control-Allow-Origin": allowedOrigin } : {}),
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-token",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    Vary: "Origin",
  };
}

export function jsonResponse(req: Request, body: ApiSuccess<unknown> | ApiFailure, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...buildCorsHeaders(req),
    },
  });
}

export function optionsResponse(req: Request) {
  if (req.headers.get("origin") && !resolveAllowedOrigin(req)) {
    return new Response(null, {
      status: 403,
      headers: {
        Vary: "Origin",
      },
    });
  }

  return new Response(null, {
    status: 204,
    headers: buildCorsHeaders(req),
  });
}
