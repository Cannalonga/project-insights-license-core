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

export function jsonResponse(body: ApiSuccess<unknown> | ApiFailure, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-token",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
    },
  });
}

export function optionsResponse() {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-token",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
    },
  });
}
