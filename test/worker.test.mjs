import assert from "node:assert/strict";
import fs from "node:fs";
import { crearWorker, invocarLux } from "../src/bridge.js";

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

// Mock global de fetch para capturar llamadas a Telegram y Brevo
let llamadas = [];
globalThis.fetch = async (url, init = {}) => {
  llamadas.push({ url: String(url), init });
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

// Prueba 2: Correo multipart anidado + adjunto con nombre peligroso + fallback DMARC
{
  llamadas = [];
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
  assert.equal(msgPrincipal.reply_markup.inline_keyboard[0][0].callback_data, "reply");

  const formAdjunto = llamadas[1].init.body;
  assert.equal(formAdjunto.get("caption"), "📎 <code>factura_&lt;2026&gt;&amp;1.pdf</code>");

  const brevoBody = JSON.parse(llamadas[2].init.body);
  assert.equal(brevoBody.attachment.length, 1);
  assert.equal(brevoBody.attachment[0].name, "factura_<2026>&1.pdf");

  const avisoDmarc = JSON.parse(llamadas[3].init.body);
  assert.match(avisoDmarc.text, /Reenvío DMARC Recuperado/);
  console.log("  [OK] 2. MIME anidado + adjunto escapado + botón corto + fallback DMARC");
}

// Prueba 3: Webhook rechaza petición sin firma X-Telegram-Bot-Api-Secret-Token
{
  const reqSinFirma = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: { chat: { id: 999999 }, text: "/enviar a@b.com X | Y" } }),
  });
  const resp = await worker.fetch(reqSinFirma, env, {});
  assert.equal(resp.status, 401);
  console.log("  [OK] 3. Webhook bloquea POST sin firma (401)");
}

// Prueba 4: Botón reply con remitente >64 bytes + Force Reply + /enviar con HTML
{
  llamadas = [];
  const reqCallback = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Telegram-Bot-Api-Secret-Token": env.TELEGRAM_WEBHOOK_SECRET,
    },
    body: JSON.stringify({
      callback_query: {
        id: "cb_1",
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

  // Ahora simulamos /enviar con HTML y barra vertical extra
  llamadas = [];
  const reqEnviar = new Request("https://lux-mail.workers.dev/", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Telegram-Bot-Api-Secret-Token": env.TELEGRAM_WEBHOOK_SECRET,
    },
    body: JSON.stringify({
      message: {
        message_id: 50,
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

console.log("\nResultado Node E2E: 4/4 pruebas aprobadas contra dist/edge.wasm");
