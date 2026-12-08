const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");

// Divide texto UTF-8 en líneas <= maxBytes sin partir caracteres multi-byte
function dividirEnBloquesUtf8(texto, maxBytes = 800) {
  const bloques = [];
  let actual = "";
  let bytesActual = 0;

  for (const ch of texto) {
    const tam = encoder.encode(ch).length;
    if (bytesActual + tam > maxBytes) {
      bloques.push(actual);
      actual = ch;
      bytesActual = tam;
    } else {
      actual += ch;
      bytesActual += tam;
    }
  }
  if (actual.length > 0) bloques.push(actual);
  return bloques;
}

// Ejecuta una llamada aislada al binario edge.wasm de Lux vía WASI stdin/stdout
export function invocarLux(wasmModule, payloadObj) {
  const json = JSON.stringify(payloadObj);
  const trama = dividirEnBloquesUtf8(json, 800).join("\n") + "\n__FIN__\n";
  const inputBuf = encoder.encode(trama);
  let inputPos = 0;

  const chunksSalida = [];
  let memory;

  const instance = new WebAssembly.Instance(wasmModule, {
    wasi_snapshot_preview1: {
      fd_write(_fd, iovs, iovsLen, nwritten) {
        const view = new DataView(memory.buffer);
        let written = 0;
        for (let i = 0; i < iovsLen; i++) {
          const ptr = view.getUint32(iovs + i * 8, true);
          const len = view.getUint32(iovs + i * 8 + 4, true);
          chunksSalida.push(new Uint8Array(memory.buffer.slice(ptr, ptr + len)));
          written += len;
        }
        view.setUint32(nwritten, written, true);
        return 0;
      },
      fd_read(_fd, iovs, iovsLen, nread) {
        const view = new DataView(memory.buffer);
        const memBytes = new Uint8Array(memory.buffer);
        let total = 0;
        for (let i = 0; i < iovsLen && inputPos < inputBuf.length; i++) {
          const ptr = view.getUint32(iovs + i * 8, true);
          const len = view.getUint32(iovs + i * 8 + 4, true);
          const n = Math.min(len, inputBuf.length - inputPos);
          memBytes.set(inputBuf.subarray(inputPos, inputPos + n), ptr);
          inputPos += n;
          total += n;
        }
        view.setUint32(nread, total, true);
        return 0;
      },
    },
  });

  memory = instance.exports.memory;
  instance.exports._start();

  const totalLen = chunksSalida.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunksSalida) {
    out.set(c, offset);
    offset += c.length;
  }

  const textoSalida = decoder.decode(out).trim();
  return JSON.parse(textoSalida);
}

// Comparación en tiempo constante para validar secretos del webhook
function compararSecretoSeguro(recibido, esperado) {
  if (typeof recibido !== "string" || typeof esperado !== "string") return false;
  const a = encoder.encode(recibido);
  const b = encoder.encode(esperado);
  const max = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < max; i++) {
    diff |= (a[i] || 0) ^ (b[i] || 0);
  }
  return diff === 0;
}

// Decodifica cabeceras RFC 2047 (=?UTF-8?B?...?= y =?UTF-8?Q?...?=)
export function decodificarRfc2047(texto) {
  if (!texto) return "";
  const sinEspaciosEntreBloques = texto.replace(/\?=\s+=\?/g, "?==?");
  return sinEspaciosEntreBloques.replace(
    /=\?([^\?]+)\?([qQbB])\?([^\?]*)\?=/g,
    (match, charset, enc, content) => {
      try {
        let bytes;
        if (enc.toUpperCase() === "B") {
          const bin = atob(content.replace(/\s+/g, ""));
          bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
        } else {
          const clean = content.replace(/_/g, " ");
          const arr = [];
          for (let i = 0; i < clean.length; i++) {
            if (clean[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(clean.slice(i + 1, i + 3))) {
              arr.push(parseInt(clean.slice(i + 1, i + 3), 16));
              i += 2;
            } else {
              arr.push(clean.charCodeAt(i));
            }
          }
          bytes = new Uint8Array(arr);
        }
        const cs = charset.toLowerCase();
        const dec = new TextDecoder(cs === "iso-8859-1" || cs === "latin1" ? "iso-8859-1" : "utf-8");
        return dec.decode(bytes);
      } catch {
        return match;
      }
    }
  );
}

function decodificarCuerpoTexto(rawBody, headersNorm) {
  const csMatch = headersNorm.match(/charset\s*=\s*"?([^";\s]+)"?/i);
  const cs = csMatch ? csMatch[1].toLowerCase() : "utf-8";
  const dec = new TextDecoder(cs === "iso-8859-1" || cs === "latin1" ? "iso-8859-1" : "utf-8");

  if (headersNorm.includes("content-transfer-encoding: base64")) {
    try {
      const b64 = rawBody.replace(/[^A-Za-z0-9+/=]/g, "");
      const bin = atob(b64);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      return dec.decode(bytes);
    } catch {
      return rawBody;
    }
  }

  if (headersNorm.includes("content-transfer-encoding: quoted-printable")) {
    const unido = rawBody.replace(/=\r?\n/g, "");
    const arr = [];
    for (let i = 0; i < unido.length; i++) {
      if (unido[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(unido.slice(i + 1, i + 3))) {
        arr.push(parseInt(unido.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        arr.push(unido.charCodeAt(i));
      }
    }
    return dec.decode(new Uint8Array(arr));
  }

  return rawBody;
}

function separarCabecerasYCuerpo(bloque) {
  let idx = bloque.indexOf("\r\n\r\n");
  if (idx !== -1) {
    return { rawHeaders: bloque.slice(0, idx), body: bloque.slice(idx + 4) };
  }
  idx = bloque.indexOf("\n\n");
  if (idx !== -1) {
    return { rawHeaders: bloque.slice(0, idx), body: bloque.slice(idx + 2) };
  }
  return { rawHeaders: "", body: bloque };
}

function extraerBoundary(headersUnfolded) {
  const m = headersUnfolded.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  return m ? (m[1] || m[2]).trim() : null;
}

function bytesABase64(bytes) {
  let bin = "";
  const paso = 0x8000;
  for (let i = 0; i < bytes.length; i += paso) {
    bin += String.fromCharCode(...bytes.subarray(i, i + paso));
  }
  return btoa(bin);
}

// Parser MIME recursivo que respeta boundary= real en todos los niveles
export function parsearMime(rawText, fallbackContentType = "") {
  const resultado = { plainBody: null, htmlBody: null, attachments: [] };

  function recorrer(bloque, ctRespaldo = "", profundidad = 0) {
    if (profundidad > 8) return;
    const { rawHeaders, body } = separarCabecerasYCuerpo(bloque);
    const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, " ");
    const headersLower = unfolded.toLowerCase();
    const ctHeader = headersLower.includes("content-type:")
      ? headersLower
      : `${headersLower}\ncontent-type: ${ctRespaldo.toLowerCase()}`;

    const boundary = extraerBoundary(unfolded) || extraerBoundary(ctRespaldo);
    if (ctHeader.includes("multipart/") && boundary) {
      const delimitador = `--${boundary}`;
      const partes = body.split(delimitador);
      // Ignora preámbulo (índice 0) y epílogo (después de --boundary--)
      for (let i = 1; i < partes.length; i++) {
        const p = partes[i];
        if (p.startsWith("--")) break;
        const limpia = p.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
        if (limpia.length > 0) recorrer(limpia, "", profundidad + 1);
      }
      return;
    }

    const esAdjunto =
      headersLower.includes("content-disposition: attachment") ||
      ((headersLower.includes("filename=") || headersLower.includes("filename*=") || headersLower.includes("name=")) &&
        !ctHeader.includes("content-type: text/plain") &&
        !ctHeader.includes("content-type: text/html") &&
        !ctHeader.includes("multipart/"));

    if (esAdjunto) {
      let filename = `adjunto_${resultado.attachments.length + 1}`;
      const fnStar = unfolded.match(/filename\*\s*=\s*[^']*'[^']*'([^;\r\n]+)/i);
      const fnSimple = unfolded.match(/(?:filename|name)\s*=\s*(?:"([^"]+)"|([^;\r\n]+))/i);

      if (fnStar) {
        try {
          filename = decodeURIComponent(fnStar[1].trim());
        } catch {
          filename = fnStar[1].trim();
        }
      } else if (fnSimple) {
        filename = decodificarRfc2047((fnSimple[1] || fnSimple[2]).trim());
      }

      const ctMatch = ctHeader.match(/content-type:\s*([^;\s\r\n]+)/i);
      const contentType = ctMatch ? ctMatch[1].trim() : "application/octet-stream";

      let fileBytes = null;
      let b64Raw = null;

      if (headersLower.includes("content-transfer-encoding: base64")) {
        try {
          b64Raw = body.replace(/[^A-Za-z0-9+/=]/g, "");
          if (b64Raw.length > 0 && b64Raw.length < 27_000_000) {
            const bin = atob(b64Raw);
            fileBytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
          }
        } catch {
          fileBytes = null;
        }
      } else {
        const decoded = decodificarCuerpoTexto(body, headersLower);
        fileBytes = encoder.encode(decoded);
        if (fileBytes.length > 0 && fileBytes.length < 20_000_000) {
          b64Raw = bytesABase64(fileBytes);
        }
      }

      if (fileBytes && fileBytes.length > 0) {
        resultado.attachments.push({ filename, contentType, bytes: fileBytes, base64: b64Raw });
      }
      return;
    }

    if (ctHeader.includes("content-type: text/html")) {
      if (resultado.htmlBody === null) {
        resultado.htmlBody = decodificarCuerpoTexto(body, headersLower);
      }
      return;
    }

    if (ctHeader.includes("content-type: text/plain") || !headersLower.includes("content-type:")) {
      if (resultado.plainBody === null) {
        resultado.plainBody = decodificarCuerpoTexto(body, headersLower);
      }
    }
  }

  recorrer(rawText, fallbackContentType, 0);
  return resultado;
}

function extraerCorreoPuro(textoRemitente, respaldo = "") {
  const m = (textoRemitente || "").match(/<([^>\s]+@[^>\s]+)>/);
  if (m) return m[1].trim();
  const directo = (textoRemitente || "").match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return directo ? directo[1].trim() : respaldo;
}

export function crearWorker(wasmModule) {
  return {
    // =====================================================================
    // MOTOR 1: ENTRADA (Email Routing -> Lux WASM -> Telegram + Respaldo)
    // =====================================================================
    async email(message, env, _ctx) {
      const botToken = env.TELEGRAM_BOT_TOKEN;
      const chatId = String(env.TELEGRAM_CHAT_ID);
      const backupEmail = env.BACKUP_EMAIL;
      const senderEmail = env.SENDER_EMAIL || "noreply@example.com";

      const headerFrom = decodificarRfc2047(message.headers.get("from") || message.from || "Desconocido");
      const headerSubject = decodificarRfc2047(message.headers.get("subject") || "Sin Asunto");
      const messageId = message.headers.get("Message-ID") || message.headers.get("message-id") || "";
      const pureEmail = extraerCorreoPuro(headerFrom, message.from || "");

      const rawText = await new Response(message.raw).text();
      const mime = parsearMime(rawText, message.headers.get("content-type") || "");

      // Limitamos el cuerpo plano enviado al motor WASM (sobrado para resumen + OTP)
      const cuerpoParaLux = (mime.plainBody || "").slice(0, 8000);

      const resLux = invocarLux(wasmModule, {
        accion: "correo_entrante",
        remitente: headerFrom,
        asunto: headerSubject,
        cuerpo_plano: cuerpoParaLux,
        tiene_html: mime.htmlBody ? "true" : "false",
        ref_id: messageId,
      });

      const keyboard = {
        inline_keyboard: [[
          { text: "✍️ Responder", callback_data: "reply" },
          { text: "🗑️ Ignorar", callback_data: "ignore" },
        ]],
      };

      try {
        await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: chatId,
            text: resLux.telegram_html,
            parse_mode: "HTML",
            reply_markup: keyboard,
          }),
        });

        if (resLux.enviar_html === "true" && mime.htmlBody) {
          const formData = new FormData();
          formData.append("chat_id", chatId);
          formData.append("document", new Blob([mime.htmlBody], { type: "text/html" }), "correo_original.html");
          await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
            method: "POST",
            body: formData,
          });
        }

        for (const att of mime.attachments) {
          const capLux = invocarLux(wasmModule, { accion: "escapar_adjunto", nombre: att.filename });
          const attForm = new FormData();
          attForm.append("chat_id", chatId);
          attForm.append("document", new Blob([att.bytes], { type: att.contentType }), att.filename);
          attForm.append("caption", capLux.caption);
          attForm.append("parse_mode", "HTML");
          await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
            method: "POST",
            body: attForm,
          });
        }
      } catch {
        console.log("Fallo al contactar Telegram.");
      }

      if (!backupEmail) return;

      try {
        await message.forward(backupEmail);
      } catch {
        let fallbackOk = false;
        if (env.BREVO_API_KEY) {
          try {
            const fallbackPayload = {
              sender: { name: env.BACKUP_SENDER_NAME || "Respaldo Cloudflare", email: senderEmail },
              to: [{ email: backupEmail }],
              replyTo: { email: pureEmail },
              subject: `[Fwd DMARC] ${headerSubject}`,
              htmlContent: mime.htmlBody || `<pre style="font-family:sans-serif;">${resLux.cuerpo_respaldo}</pre>`,
            };

            if (mime.attachments.length > 0) {
              fallbackPayload.attachment = mime.attachments
                .filter((a) => a.base64)
                .map((a) => ({ name: a.filename, content: a.base64 }));
            }

            const brevoFallback = await fetch("https://api.brevo.com/v3/smtp/email", {
              method: "POST",
              headers: {
                accept: "application/json",
                "api-key": env.BREVO_API_KEY,
                "content-type": "application/json",
              },
              body: JSON.stringify(fallbackPayload),
            });
            fallbackOk = brevoFallback.ok;
          } catch {
            fallbackOk = false;
          }
        }

        const statusNotice = fallbackOk
          ? `🔄 <b>Reenvío DMARC Recuperado</b>\nCloudflare bloqueó el reenvío nativo de <code>${resLux.safe_from}</code>, pero se entregó exitosamente una copia de respaldo a <code>${backupEmail}</code> vía Brevo SMTP.`
          : `⚠️ <b>Error Crítico de Reenvío</b>\nNo se pudo entregar la copia a <code>${backupEmail}</code> ni por Cloudflare ni por el fallback de Brevo.`;

        await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: chatId,
            text: statusNotice,
            parse_mode: "HTML",
          }),
        });
      }
    },

    // =====================================================================
    // MOTOR 2: SALIDA (Webhook firmado -> Lux WASM -> Brevo / Telegram)
    // =====================================================================
    async fetch(request, env, _ctx) {
      if (request.method !== "POST") {
        return new Response("Método no permitido", { status: 405 });
      }

      if (env.TELEGRAM_WEBHOOK_SECRET) {
        const tokenHeader = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
        if (!compararSecretoSeguro(tokenHeader, env.TELEGRAM_WEBHOOK_SECRET)) {
          return new Response("Firma de webhook inválida", { status: 401 });
        }
      }

      const botToken = env.TELEGRAM_BOT_TOKEN;
      const chatId = String(env.TELEGRAM_CHAT_ID);
      const senderEmail = env.SENDER_EMAIL || "noreply@example.com";

      try {
        const payload = await request.json();

        // 1. INTERCEPTOR DE BOTONES (Callback Queries)
        if (payload.callback_query) {
          const cb = payload.callback_query;
          const data = cb.data || "";
          const cbChatId = String(cb.message?.chat?.id ?? "");

          if (cbChatId !== chatId) return new Response("No autorizado", { status: 403 });

          if (data === "ignore") {
            await fetch(`https://api.telegram.org/bot${botToken}/editMessageReplyMarkup`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                chat_id: cbChatId,
                message_id: cb.message.message_id,
                reply_markup: { inline_keyboard: [] },
              }),
            });
          } else if (data === "reply" || data.startsWith("reply|")) {
            const originalText = cb.message.text || "";
            const fromMatch = originalText.match(/^De:\s*(.+)$/m);
            const targetEmail = data.startsWith("reply|")
              ? data.slice(6).trim()
              : extraerCorreoPuro(fromMatch ? fromMatch[1] : "");

            const subjectMatch = originalText.match(/^Asunto:\s*(.+)$/m);
            const originalSubject = subjectMatch ? subjectMatch[1].trim() : "Sin Asunto";
            const refMatch = originalText.match(/^Ref:\s*(.+)$/m);
            const originalMessageId = refMatch ? refMatch[1].trim() : "";

            const resLux = invocarLux(wasmModule, {
              accion: "formatear_respuesta",
              asunto: originalSubject,
              texto: "",
            });

            await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                chat_id: cbChatId,
                text: `[${targetEmail}][${resLux.asunto_respuesta}][${originalMessageId}] Escribe tu respuesta abajo:`,
                reply_markup: { force_reply: true, selective: true },
              }),
            });
          }

          await fetch(`https://api.telegram.org/bot${botToken}/answerCallbackQuery`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ callback_query_id: cb.id }),
          });
          return new Response("OK", { status: 200 });
        }

        // 2. INTERCEPTOR DE TEXTO (Force Reply y Comandos)
        if (payload.message && payload.message.text) {
          const reqChatId = String(payload.message.chat.id);
          const text = payload.message.text;

          if (reqChatId !== chatId) return new Response("No autorizado", { status: 403 });

          // 2.1 Respuesta Nativa (Force Reply)
          if (payload.message.reply_to_message) {
            const replyMsg = payload.message.reply_to_message.text || "";
            const metaMatch = replyMsg.match(/^\[(.*?)\]\[(.*?)\]\[(.*?)\]/);
            if (metaMatch) {
              const toEmail = metaMatch[1];
              const subject = metaMatch[2];
              const msgId = metaMatch[3];

              const resLux = invocarLux(wasmModule, {
                accion: "formatear_respuesta",
                asunto: subject,
                texto: text,
              });

              const brevoPayload = {
                sender: { name: env.SENDER_NAME || "lux-mail", email: senderEmail },
                to: [{ email: toEmail }],
                subject: resLux.asunto_respuesta,
                htmlContent: resLux.html_cuerpo,
              };

              if (msgId && msgId.length > 0) {
                brevoPayload.headers = {
                  "In-Reply-To": msgId,
                  References: msgId,
                };
              }

              const brevoReq = await fetch("https://api.brevo.com/v3/smtp/email", {
                method: "POST",
                headers: {
                  accept: "application/json",
                  "api-key": env.BREVO_API_KEY,
                  "content-type": "application/json",
                },
                body: JSON.stringify(brevoPayload),
              });

              const replyFeedback = brevoReq.ok
                ? `✅ Respuesta enlazada al hilo de ${toEmail}`
                : "❌ Error en API de Brevo. Verifica tu BREVO_API_KEY.";

              await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  chat_id: chatId,
                  text: replyFeedback,
                  reply_to_message_id: payload.message.message_id,
                }),
              });
              return new Response("OK", { status: 200 });
            }
          }

          // 2.2 Comando /ayuda
          if (text.trim() === "/ayuda" || text.trim() === "/start") {
            await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                chat_id: chatId,
                text: "⚡ <b>lux-mail activo</b> (Motor Lux v3.2.0 WASM)\n\n• <b>Enviar correo:</b> <code>/enviar destino@dominio.com Asunto | Mensaje</code>\n• <b>Responder hilo:</b> pulsa ✍️ <i>Responder</i> en cualquier correo entrante.",
                parse_mode: "HTML",
              }),
            });
            return new Response("OK", { status: 200 });
          }

          // 2.3 Comando /enviar
          if (text.startsWith("/enviar")) {
            const resLux = invocarLux(wasmModule, {
              accion: "comando_enviar",
              texto: text,
            });

            if (resLux.ok !== "true") {
              await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  chat_id: chatId,
                  text: resLux.error,
                  parse_mode: "HTML",
                }),
              });
              return new Response("OK", { status: 200 });
            }

            const brevoReq = await fetch("https://api.brevo.com/v3/smtp/email", {
              method: "POST",
              headers: {
                accept: "application/json",
                "api-key": env.BREVO_API_KEY,
                "content-type": "application/json",
              },
              body: JSON.stringify({
                sender: { name: env.PANEL_SENDER_NAME || "lux-mail Panel", email: senderEmail },
                to: [{ email: resLux.para }],
                subject: resLux.asunto,
                htmlContent: resLux.html_cuerpo,
              }),
            });

            const replyMessage = brevoReq.ok
              ? `✅ Correo nuevo enviado a ${resLux.para}`
              : "❌ Error en API de Brevo.";

            await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ chat_id: chatId, text: replyMessage }),
            });
          }
        }

        return new Response("OK", { status: 200 });
      } catch {
        return new Response("Error interno", { status: 500 });
      }
    },
  };
}
