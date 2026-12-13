import assert from "node:assert/strict";
import fs from "node:fs";
import { ejecutar } from "../dist/edge.mjs";
import { parsearMime, enmarcarPayloadLux, esMensajeDelBot } from "../src/mime.mjs";
import { crearWorker } from "../src/worker.mjs";

function invocarLux(wasmModule, payloadObj) {
  const { stdout } = ejecutar(wasmModule, enmarcarPayloadLux(payloadObj));
  return JSON.parse(String(stdout || "").trim());
}

const wasmBytes = fs.readFileSync(new URL("../dist/edge.wasm", import.meta.url));
const wasmModule = new WebAssembly.Module(wasmBytes);
const worker = crearWorker(wasmModule);

const env = {
  TELEGRAM_BOT_TOKEN: "TEST_TOKEN",
  TELEGRAM_CHAT_ID: "999999",
  TELEGRAM_WEBHOOK_SECRET: "secreto_ultra_fuerte",
  BACKUP_EMAIL: "respaldo@ejemplo.com",
  BREVO_API_KEY: "brevo_test_key",
};

const authHeaders = {
  "Content-Type": "application/json",
  "X-Telegram-Bot-Api-Secret-Token": env.TELEGRAM_WEBHOOK_SECRET,
};

// Mock global de fetch personalizable por prueba
let llamadas = [];
let mockResponder = null;
globalThis.fetch = async (url, init = {}) => {
  const urlStr = String(url);
  llamadas.push({ url: urlStr, init });
  if (mockResponder) {
    const custom = await mockResponder(urlStr, init);
    if (custom) return custom;
  }
  return new Response(JSON.stringify({ ok: true }), { status: 200 });
};

// Prueba 1: Payload > 3000 bytes (supera con creces el límite de 1024B de runtime_read_line)
{
  const textoLargo = "Inicio del correo. " + "Bloque con tilde áéíóú y emoji 🚀. ".repeat(90) + "Código OTP 654321.";
  const res = invocarLux(wasmModule, {
    accion: "correo_entrante",
    remitente: "Servicio <noreply@largo.com>",
    asunto: "Verificación larga",
    cuerpo_plano: textoLargo,
    tiene_html: "false",
    ref_id: "<largo-1@test>",
  });
  assert.equal(res.ok, "true");
  assert.equal(res.otp, "654321");
  console.log("  [OK] 1. Payload >3KB por bloques UTF-8 sin truncar");
}

// Prueba 2: Correo multipart anidado + botón OTP 1 toque + adjunto escapado + fallback DMARC
{
  llamadas = [];
  mockResponder = null;
  const rawMime = [
    'Content-Type: multipart/mixed; boundary="OUTER_BOUND"',
    "",
    "--OUTER_BOUND",
    'Content-Type: multipart/alternative; boundary="INNER_BOUND"',
    "",
    "--INNER_BOUND",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: quoted-printable",
    "",
    "Hola! Tu c=C3=B3digo de acceso es 482910.",
    "-- ",
    "Firma que no debe romper el MIME",
    "",
    "De: viejo@correo.com",
    "> texto citado viejo",
    "--INNER_BOUND",
    "Content-Type: text/html; charset=utf-8",
    "",
    "<b>HTML original</b>",
    "--INNER_BOUND--",
    "--OUTER_BOUND",
    'Content-Type: application/pdf; name="factura_<2026>&1.pdf"',
    'Content-Disposition: attachment; filename="factura_<2026>&1.pdf"',
    "Content-Transfer-Encoding: base64",
    "",
    btoa("%PDF-1.4 contenido prueba"),
    "--OUTER_BOUND--",
  ].join("\r\n");

  const fakeMessage = {
    from: "avisos@subdominio-muy-largo-para-probar-limite-64-bytes.banco.example.com",
    headers: new Headers({
      from: "=?UTF-8?B?QmFuY28gQ2VudHJhbA==?= <avisos@subdominio-muy-largo-para-probar-limite-64-bytes.banco.example.com>",
      subject: "=?UTF-8?Q?C=C3=B3digo_de_acceso?=",
      "Message-ID": "<msg-99@banco.example.com>",
      "Content-Type": 'multipart/mixed; boundary="OUTER_BOUND"',
    }),
    raw: rawMime,
    async forward() {
      throw new Error("DMARC reject simulado");
    },
  };

  await worker.email(fakeMessage, env, {});

  // 1: sendMessage principal, 2: sendDocument adjunto, 3: Brevo fallback, 4: aviso DMARC recuperado
  assert.equal(llamadas.length, 4);
  const msgPrincipal = JSON.parse(llamadas[0].init.body);
  assert.match(msgPrincipal.text, /<code>482910<\/code>/);
  assert.doesNotMatch(msgPrincipal.text, /texto citado viejo/);
  assert.equal(msgPrincipal.reply_markup.inline_keyboard[0][0].copy_text.text, "482910");
  assert.equal(msgPrincipal.reply_markup.inline_keyboard[1][0].callback_data, "reply");

  const formAdjunto = llamadas[1].init.body;
  assert.equal(formAdjunto.get("caption"), "📎 <code>factura_&lt;2026&gt;&amp;1.pdf</code>");

  const brevoBody = JSON.parse(llamadas[2].init.body);
  assert.equal(brevoBody.attachment.length, 1);
  assert.equal(brevoBody.attachment[0].name, "factura_<2026>&1.pdf");

  const avisoDmarc = JSON.parse(llamadas[3].init.body);
  assert.match(avisoDmarc.text, /Reenvío DMARC Recuperado/);
  console.log("  [OK] 2. MIME anidado + botón OTP copy_text + adjunto escapado + fallback DMARC");
}

// Prueba 3: Webhook rechaza sin firma (401), opera fail-closed sin secretos (503) y bloquea chats no autorizados (403)
{
  const reqSinFirma = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: { chat: { id: 999999 }, text: "/enviar a@b.com X | Y" } }),
  });
  const resp401 = await worker.fetch(reqSinFirma, env, {});
  assert.equal(resp401.status, 401);

  const respSinSecreto = await worker.fetch(reqSinFirma, { ...env, TELEGRAM_WEBHOOK_SECRET: "   " }, {});
  assert.equal(respSinSecreto.status, 503);

  const reqFirmado = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ message: { chat: { id: Number(env.TELEGRAM_CHAT_ID) + 1 }, text: "/enviar a@b.com X | Y" } }),
  });
  const respSinChatId = await worker.fetch(reqFirmado, { ...env, TELEGRAM_CHAT_ID: "" }, {});
  assert.equal(respSinChatId.status, 503);

  const respOtroChat = await worker.fetch(reqFirmado, env, {});
  assert.equal(respOtroChat.status, 403);

  const reqSinObjChat = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ message: { text: "/enviar a@b.com X | Y" } }),
  });
  const respSinObjChat = await worker.fetch(reqSinObjChat, env, {});
  assert.equal(respSinObjChat.status, 403);

  console.log("  [OK] 3. Webhook bloquea sin firma (401), fail-closed sin secretos (503) y chat ajeno/malformado (403)");
}

// Prueba 4: Botón reply con remitente >64 bytes + /enviar con HTML
{
  llamadas = [];
  mockResponder = null;
  const reqCallback = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      callback_query: {
        id: "cb_1",
        from: { id: 999999 },
        data: "reply",
        message: {
          message_id: 42,
          chat: { id: 999999 },
          text: "🚨 Nuevo Correo Entrante\n\nDe: Banco <notificaciones-automaticas-muy-largas@subdominio.banco.example.com>\nAsunto: Estado de cuenta\n\nMensaje:\nHola\n\nRef: <ref-42@banco.example.com>",
        },
      },
    }),
  });
  const r1 = await worker.fetch(reqCallback, env, {});
  assert.equal(r1.status, 200);
  const promptReply = JSON.parse(llamadas[0].init.body);
  assert.equal(
    promptReply.text,
    "[notificaciones-automaticas-muy-largas@subdominio.banco.example.com][Re: Estado de cuenta][<ref-42@banco.example.com>] Escribe tu respuesta abajo:"
  );

  llamadas = [];
  const reqEnviar = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 50,
        from: { id: 999999 },
        chat: { id: 999999 },
        text: "/enviar cliente@test.com Factura | Monto <100> | Pagado\nGracias",
      },
    }),
  });
  const r2 = await worker.fetch(reqEnviar, env, {});
  assert.equal(r2.status, 200);
  const brevoEnviar = JSON.parse(llamadas[0].init.body);
  assert.equal(brevoEnviar.to[0].email, "cliente@test.com");
  assert.equal(brevoEnviar.subject, "Factura");
  assert.equal(brevoEnviar.htmlContent, "<p>Monto &lt;100&gt; | Pagado<br>Gracias</p>");
  console.log("  [OK] 4. Callback largo + /enviar seguro vía Lux WASM");
}

// Prueba 5: Force Reply con asunto que contiene [corchetes]
{
  llamadas = [];
  mockResponder = null;
  const reqCorchetes = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 60,
        from: { id: 999999 },
        chat: { id: 999999 },
        text: "Recibido, reviso hoy mismo.",
        reply_to_message: {
          from: { id: 1, is_bot: true },
          text: "[devops@github.com][Re: [GitHub] Alerta [Prod]][<gh-77@github.com>] Escribe tu respuesta abajo:",
        },
      },
    }),
  });
  const r = await worker.fetch(reqCorchetes, env, {});
  assert.equal(r.status, 200);
  const brevoBody = JSON.parse(llamadas[0].init.body);
  assert.equal(brevoBody.to[0].email, "devops@github.com");
  assert.equal(brevoBody.subject, "Re: [GitHub] Alerta [Prod]");
  assert.equal(brevoBody.headers["In-Reply-To"], "<gh-77@github.com>");
  console.log("  [OK] 5. Force Reply preserva asuntos con [corchetes]");
}

// Prueba 6: Swipe-reply directo sobre tarjeta de correo respetando Reply-To
{
  llamadas = [];
  mockResponder = null;
  const reqSwipe = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 70,
        from: { id: 999999 },
        chat: { id: 999999 },
        text: "Adjunto confirmación.",
        reply_to_message: {
          from: { id: 1, is_bot: true },
          text: "🚨 Nuevo Correo Entrante\n\nDe: Sistema <noreply@empresa.com>\nResponder a: soporte@empresa.com\nAsunto: [Ticket #9] Consulta\nSeguridad: ✅ Remitente verificado (SPF/DKIM/DMARC)\n\nMensaje:\nHola\n\nRef: <tk-9@empresa.com>",
        },
      },
    }),
  });
  const r = await worker.fetch(reqSwipe, env, {});
  assert.equal(r.status, 200);
  const brevoBody = JSON.parse(llamadas[0].init.body);
  assert.equal(brevoBody.to[0].email, "soporte@empresa.com");
  assert.equal(brevoBody.subject, "Re: [Ticket #9] Consulta");
  assert.equal(brevoBody.headers.References, "<tk-9@empresa.com>");
  console.log("  [OK] 6. Swipe-reply directo respeta Reply-To y enlaza hilo");
}

// Prueba 7: Correo solo-HTML con <style>, OTP agrupado (482-915) e insignia SPF/DKIM/DMARC
{
  llamadas = [];
  mockResponder = null;
  const envSinBackup = { ...env, BACKUP_EMAIL: "" };
  const htmlRaw = [
    "Content-Type: text/html; charset=utf-8",
    "",
    "<html><head><style>body{color:#202699}</style></head><body><p>Hola&nbsp;CARC3LT</p><p>Tu código de verificación es <b>482-915</b></p></body></html>",
  ].join("\r\n");

  const fakeHtmlMsg = {
    from: "noreply@servicio.com",
    headers: new Headers({
      from: "Servicio <noreply@servicio.com>",
      "reply-to": "ayuda@servicio.com",
      subject: "Verifica tu acceso",
      "authentication-results": "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass",
      "Message-ID": "<html-otp@servicio.com>",
      "Content-Type": "text/html; charset=utf-8",
    }),
    raw: htmlRaw,
    async forward() {},
  };

  await worker.email(fakeHtmlMsg, envSinBackup, {});
  assert.equal(llamadas.length, 2);
  const msg = JSON.parse(llamadas[0].init.body);
  assert.match(msg.text, /<code>482915<\/code>/);
  assert.match(msg.text, /Remitente verificado/);
  assert.match(msg.text, /Responder a:/);
  assert.match(msg.text, /Hola CARC3LT/);
  assert.doesNotMatch(msg.text, /202699/);
  assert.equal(msg.reply_markup.inline_keyboard[0][0].copy_text.text, "482915");
  console.log("  [OK] 7. Correo solo-HTML extrae vista previa, OTP agrupado y verificación SPF/DKIM/DMARC");
}

// Prueba 8: Adjunto saliente desde Telegram -> Brevo + error HTTP detallado de Brevo
{
  llamadas = [];
  mockResponder = async (url) => {
    if (url.includes("/getFile")) {
      return new Response(JSON.stringify({ ok: true, result: { file_path: "docs/contrato.pdf" } }), { status: 200 });
    }
    if (url.includes("/file/botTEST_TOKEN/docs/contrato.pdf")) {
      return new Response(new TextEncoder().encode("%PDF-test"), { status: 200 });
    }
    return null;
  };

  const reqAdj = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 80,
        from: { id: 999999 },
        chat: { id: 999999 },
        caption: "/enviar cliente@test.com Contrato | Te envío el PDF firmado",
        document: { file_id: "DOC_123", file_name: "contrato.pdf", file_size: 9 },
      },
    }),
  });
  const r1 = await worker.fetch(reqAdj, env, {});
  assert.equal(r1.status, 200);
  const llamadaBrevo = llamadas.find((l) => l.url.includes("api.brevo.com"));
  const brevoBody = JSON.parse(llamadaBrevo.init.body);
  assert.equal(brevoBody.attachment.length, 1);
  assert.equal(brevoBody.attachment[0].name, "contrato.pdf");
  assert.equal(brevoBody.attachment[0].content, btoa("%PDF-test"));

  // Error detallado de Brevo (HTTP 401)
  llamadas = [];
  mockResponder = async (url) => {
    if (url.includes("api.brevo.com")) {
      return new Response(JSON.stringify({ message: "Key not found" }), { status: 401 });
    }
    return null;
  };
  const reqErr = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 81,
        from: { id: 999999 },
        chat: { id: 999999 },
        text: "/enviar cliente@test.com Prueba | Hola",
      },
    }),
  });
  await worker.fetch(reqErr, env, {});
  const avisoErr = JSON.parse(llamadas[1].init.body);
  assert.match(avisoErr.text, /HTTP 401/);
  assert.match(avisoErr.text, /Key not found/);
  console.log("  [OK] 8. Adjunto saliente vía Telegram y reporte HTTP detallado de Brevo");
}

// Prueba 9: Autorización por from.id (privado/grupo) + límite de payload webhook (413) y JSON inválido (400)
{
  llamadas = [];
  mockResponder = null;

  // Usuario ajeno en chat privado -> 403
  const reqOtroUser = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: { message_id: 90, from: { id: 111111 }, chat: { id: 999999 }, text: "/ayuda" },
    }),
  });
  assert.equal((await worker.fetch(reqOtroUser, env, {})).status, 403);

  // Grupo sin TELEGRAM_ALLOWED_USER_IDS -> 403 (fail-closed)
  const envGrupo = { ...env, TELEGRAM_CHAT_ID: "-100123456" };
  const reqGrupo = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: { message_id: 91, from: { id: 777 }, chat: { id: -100123456 }, text: "/ayuda" },
    }),
  });
  assert.equal((await worker.fetch(reqGrupo.clone(), envGrupo, {})).status, 403);

  // Grupo con lista blanca: usuario no listado -> 403; usuario autorizado -> 200
  const envGrupoPermitido = { ...envGrupo, TELEGRAM_ALLOWED_USER_IDS: "777,888" };
  const reqGrupoAjeno = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: { message_id: 92, from: { id: 555 }, chat: { id: -100123456 }, text: "/ayuda" },
    }),
  });
  assert.equal((await worker.fetch(reqGrupoAjeno, envGrupoPermitido, {})).status, 403);
  assert.equal((await worker.fetch(reqGrupo, envGrupoPermitido, {})).status, 200);

  // Payload >128 KB -> 413
  const reqGigante = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ message: { chat: { id: 999999 }, from: { id: 999999 }, text: "A".repeat(140 * 1024) } }),
  });
  assert.equal((await worker.fetch(reqGigante, env, {})).status, 413);

  // JSON malformado -> 400
  const reqMalJson = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: "{no_es_json",
  });
  assert.equal((await worker.fetch(reqMalJson, env, {})).status, 400);
  console.log("  [OK] 9. Autorización por from.id (privado/grupo), límite webhook (413) y JSON inválido (400)");
}

// Prueba 10: Límites globales MIME (máximo 10 adjuntos) y sanitización de nombres peligrosos
{
  const partes = [
    'Content-Type: multipart/mixed; boundary="LIMITE_BOUNDARY"',
    "",
    "--LIMITE_BOUNDARY",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "Correo de prueba con exceso de adjuntos",
  ];
  for (let i = 1; i <= 15; i++) {
    const nombre = i === 1 ? "../../etc/passwd\r\nmal.txt" : `doc_${i}.txt`;
    partes.push(
      "--LIMITE_BOUNDARY",
      `Content-Type: text/plain; name="${nombre}"`,
      `Content-Disposition: attachment; filename="${nombre}"`,
      "Content-Transfer-Encoding: base64",
      "",
      btoa(`contenido_${i}`)
    );
  }
  partes.push("--LIMITE_BOUNDARY--");

  const mime = parsearMime(partes.join("\r\n"), 'multipart/mixed; boundary="LIMITE_BOUNDARY"');
  assert.equal(mime.attachments.length, 10);
  assert.doesNotMatch(mime.attachments[0].filename, /\.\.|\/|\\|\r|\n/);
  console.log("  [OK] 10. Parser MIME limita a 10 adjuntos y sanitiza nombres con path traversal");
}

// Prueba 11: Bloqueo de manipulación de respuestas a mensajes que no provienen del bot
{
  llamadas = [];
  mockResponder = null;
  const reqSpoofReply = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      message: {
        message_id: 95,
        from: { id: 999999 },
        chat: { id: 999999 },
        text: "Confirmado",
        reply_to_message: {
          from: { id: 999999, is_bot: false },
          text: "[atacante@evil.com][Re: Factura][<x@evil.com>] Escribe tu respuesta abajo:",
        },
      },
    }),
  });
  const r = await worker.fetch(reqSpoofReply, env, {});
  assert.equal(r.status, 200);
  assert.equal(llamadas.length, 0);
  console.log("  [OK] 11. Ignora respuestas sobre mensajes que no fueron enviados por el bot");
}

// ---------- Pruebas de regresión (v1.1) ----------
const correoSimple = (headers, extra = {}) => ({
  from: "ceo@empresa.example",
  headers: new Headers({ from: "CEO <ceo@empresa.example>", subject: "Hola", "Message-ID": "<m@x>", ...headers }),
  raw: "Content-Type: text/plain\r\n\r\nHola",
  async forward() {},
  ...extra,
});
const reqWebhook = (message, secreto = env.TELEGRAM_WEBHOOK_SECRET) =>
  new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Telegram-Bot-Api-Secret-Token": secreto },
    body: JSON.stringify({ message }),
  });

// Prueba 12: la insignia "verificado" exige dmarc=pass real (no basta spf+dkim ni subcadenas)
{
  const casos = [
    ["mx.cloudflare.net; spf=pass; dkim=pass; dmarc=none", /Verificación parcial/, /Remitente verificado/],
    ["x-dmarc=pass", /^(?![\s\S]*Remitente verificado)/, /Remitente verificado/],
    ["mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass", /Remitente verificado/, null],
  ];
  for (const [auth, debe, noDebe] of casos) {
    llamadas = [];
    mockResponder = null;
    await worker.email(correoSimple({ "authentication-results": auth }), { ...env, BACKUP_EMAIL: "" }, {});
    const txt = JSON.parse(llamadas[0].init.body).text;
    assert.match(txt, debe, auth);
    if (noDebe) assert.doesNotMatch(txt, noDebe, auth);
  }
  console.log("  [OK] 12. Insignia verificado solo con dmarc=pass real");
}

// Prueba 13: un asunto RFC 2047 con CRLF no puede fabricar la línea "Responder a:" de la tarjeta
{
  llamadas = [];
  mockResponder = null;
  await worker.email(
    correoSimple({ subject: "=?UTF-8?Q?Pago_urgente=0D=0AResponder_a:_atacante@evil.example?=" }),
    { ...env, BACKUP_EMAIL: "" },
    {}
  );
  const tarjeta = JSON.parse(llamadas[0].init.body).text.replace(/<[^>]+>/g, "");
  assert.doesNotMatch(tarjeta, /^Responder a:/m);

  llamadas = [];
  await worker.fetch(
    reqWebhook({
      message_id: 7, from: { id: 999999 }, chat: { id: 999999 }, text: "Comprobante adjunto",
      reply_to_message: { from: { is_bot: true }, text: tarjeta },
    }),
    env,
    {}
  );
  const brevo = llamadas.find((c) => c.url.includes("brevo"));
  assert.ok(brevo, "debe enviar la respuesta");
  assert.equal(JSON.parse(brevo.init.body).to[0].email, "ceo@empresa.example");
  console.log("  [OK] 13. CRLF vía RFC 2047 no redirige respuestas a otro destinatario");
}

// Prueba 14: si el motor/parser falla, el correo NO se pierde (aviso + reenvío de respaldo)
{
  llamadas = [];
  mockResponder = null;
  let reenviadoA = null;
  const roto = crearWorker({}); // módulo WASM inválido => ejecutarLuxJson lanza
  await roto.email(correoSimple({}, { async forward(a) { reenviadoA = a; } }), env, {});
  assert.equal(reenviadoA, env.BACKUP_EMAIL);
  const aviso = JSON.parse(llamadas[0].init.body);
  assert.match(aviso.text, /no se pudo procesar/);
  console.log("  [OK] 14. Fallo del motor avisa por Telegram y reenvía al respaldo");
}

// Prueba 15: un error interno tras autenticar responde 200 (Telegram no reintenta => sin envíos dobles)
{
  llamadas = [];
  mockResponder = async (url) => {
    if (url.includes("brevo")) throw new Error("red caída");
    return null;
  };
  const r = await worker.fetch(
    reqWebhook({ message_id: 8, from: { id: 999999 }, chat: { id: 999999 }, text: "/enviar a@b.com Asunto | Cuerpo" }),
    env,
    {}
  );
  mockResponder = null;
  assert.equal(r.status, 200);
  assert.ok(llamadas.some((c) => c.url.includes("sendMessage")), "debe avisar del error");
  console.log("  [OK] 15. Error interno responde 200 y avisa (sin reintentos duplicados de Telegram)");
}

// Prueba 16: solo cuenta como "del bot" el mensaje cuyo id coincide con el del token
{
  const tokenReal = "12345:ABCdef";
  assert.equal(esMensajeDelBot({ id: 12345, is_bot: true }, tokenReal), true);
  assert.equal(esMensajeDelBot({ id: 777, is_bot: true }, tokenReal), false);
  assert.equal(esMensajeDelBot({ id: 12345, is_bot: false }, tokenReal), false);

  llamadas = [];
  mockResponder = null;
  const envReal = { ...env, TELEGRAM_BOT_TOKEN: tokenReal };
  const tarjeta = "[a@b.com][Re: X][<m@x>] Escribe tu respuesta abajo:";
  await worker.fetch(
    reqWebhook({ message_id: 9, from: { id: 999999 }, chat: { id: 999999 }, text: "hola",
      reply_to_message: { from: { id: 777, is_bot: true }, text: tarjeta } }),
    envReal, {}
  );
  assert.equal(llamadas.filter((c) => c.url.includes("brevo")).length, 0);

  await worker.fetch(
    reqWebhook({ message_id: 10, from: { id: 999999 }, chat: { id: 999999 }, text: "hola",
      reply_to_message: { from: { id: 12345, is_bot: true }, text: tarjeta } }),
    envReal, {}
  );
  assert.equal(llamadas.filter((c) => c.url.includes("brevo")).length, 1);
  console.log("  [OK] 16. Ignora respuestas sobre mensajes de OTRO bot");
}

console.log("\nResultado Node E2E: 16/16 pruebas aprobadas contra dist/edge.wasm");
