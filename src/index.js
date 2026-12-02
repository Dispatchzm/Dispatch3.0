
const PROJECT_ID = "dispatchzm-f6d78";
const COOKIE_NAME = "dispatch_session";

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").find(
    (part) => part.trim().startsWith(name + "=")
  );
  return item ? item.trim().slice(name.length + 1) : null;
}

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;

  const header = JSON.parse(
    new TextDecoder().decode(base64UrlToBytes(parts[0]))
  );

  const claims = JSON.parse(
    new TextDecoder().decode(base64UrlToBytes(parts[1]))
  );

  if (header.alg !== "RS256" || !header.kid) return false;

  const now = Math.floor(Date.now() / 1000);

  if (
    claims.aud !== PROJECT_ID ||
    claims.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
    !claims.sub ||
    claims.sub !== claims.user_id ||
    claims.exp <= now ||
    claims.iat > now ||
    claims.auth_time > now
  ) return false;

  const response = await fetch(
    "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
  );

  if (!response.ok) return false;

  const certificates = await response.json();
  const certificate = certificates[header.kid];
  if (!certificate) return false;

  const pem = certificate
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s/g, "");

  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));

  const key = await crypto.subtle.importKey(
    "spki",
    der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64UrlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  return valid ? claims : false;
}

function responseWithCookie(message, cookie) {
  return new Response(message, {
    status: 200,
    headers: {
      "Content-Type": "text/plain",
      "Set-Cookie": cookie,
      "Cache-Control": "no-store"
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/session" && request.method === "POST") {
      try {
        const body = await request.json();
        if (!body.token || typeof body.token !== "string") {
          return new Response("Missing token", { status: 400 });
        }

        const claims = await verifyFirebaseToken(body.token);
        if (!claims) {
          return new Response("Invalid login", { status: 401 });
        }

        const maxAge = Math.max(
          0,
          Math.min(claims.exp - Math.floor(Date.now() / 1000), 3600)
        );

        return responseWithCookie(
          "Login successful",
          `${COOKIE_NAME}=${body.token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`
        );
      } catch {
        return new Response("Login failed", { status: 401 });
      }
    }
    if (path === "/api/register" && request.method === "POST") {
      try {
        const body = await request.json();

        if (
          !body.token ||
          typeof body.token !== "string" ||
          typeof body.full_name !== "string" ||
          typeof body.phone !== "string" ||
          typeof body.role !== "string"
        ) {
          return new Response("Missing registration details", { status: 400 });
        }

        const claims = await verifyFirebaseToken(body.token);

        if (!claims || !claims.sub || !claims.email) {
          return new Response("Invalid registration token", { status: 401 });
        }

        const fullName = body.full_name.trim();
        const phone = body.phone.trim();
        const role = body.role.trim();

        if (!fullName || !phone || !["Customer with a load", "Transporter with a truck", "Both"].includes(role)) {
          return new Response("Invalid registration details", { status: 400 });
        }

        await env.DB.prepare(
          `INSERT INTO user_profiles
            (firebase_uid, full_name, email, phone, role)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(firebase_uid) DO UPDATE SET
             full_name = excluded.full_name,
             email = excluded.email,
             phone = excluded.phone,
             role = excluded.role`
        ).bind(
          claims.sub,
          fullName,
          claims.email,
          phone,
          role
        ).run();

        const maxAge = Math.max(
          0,
          Math.min(claims.exp - Math.floor(Date.now() / 1000), 3600)
        );

        return responseWithCookie(
          "Registration successful",
          `${COOKIE_NAME}=${body.token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`
        );
      } catch {
        return new Response("Registration failed", { status: 500 });
      }
    }
    if (path === "/api/logout") {
      return responseWithCookie(
        "Logged out",
        `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
      );
    }

    if (path === "/") {
  return Response.redirect(`${url.origin}/index.html`, 302);
}

    if (path === "/login.html" || path === "/register.html") {
      return env.ASSETS.fetch(request);
    }

    const token = getCookie(request, COOKIE_NAME);
    if (!token || !(await verifyFirebaseToken(token))) {
      return Response.redirect(`${url.origin}/login.html`, 302);
    }

    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "private, no-store");

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
