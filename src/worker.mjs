import { ejecutar } from "../dist/edge.mjs";

const decoder = new TextDecoder("utf-8");
const MAX_OUTBOUND_ATT_BYTES = 10 * 1024 * 1024;
const MAX_WEBHOOK_BYTES = 128 * 1024;
const MAX_RAW_EMAIL_BYTES = 20 * 1024 * 1024;

import { parsearMime, decodificarRfc2047, enmarcarPayloadLux, compararSecretoSeguro, bytesABase64, prepararHtmlParaLux, sanitizarNombreArchivo, sanitizarCabeceraLinea, esCorreoValido, esUsuarioTelegramAutorizado, esMensajeDelBot, escaparHtml, leerBytesConLimite } from "./mime.mjs";

// Las cabeceras decodificadas (RFC 2047) pueden traer CR/LF: se aplanan SIEMPRE antes de que
// lleguen a la tarjeta de Telegram, de la que luego se re-parsean destinatario y asunto.
const limpiarCabecera = (valor, max = 998) => sanitizarCabeceraLinea(decodificarRfc2047(valor), max);

function extraerCorreoPuro(textoRemitente, respaldo = "") {
  const m = (textoRemitente || "").match(/<([^>\s]+@[^>\s]+)>/);
  if (m) return m[1].trim();
  const directo = (textoRemitente || "").match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return directo ? directo[1].trim() : respaldo;
}

function extraerMetaRespuesta(replyMsg) {
  if (!replyMsg) return null;

  const construirMeta = (correoRaw, asuntoRaw, msgIdRaw) => {
    const toEmail = String(correoRaw || "").trim();
    if (!esCorreoValido(toEmail)) return null;
    return {
      toEmail,
      subject: sanitizarCabeceraLinea(asuntoRaw || "Sin Asunto", 250) || "Sin Asunto",
      msgId: sanitizarCabeceraLinea(msgIdRaw || "", 250),
    };
  };

  // 1) Prompt Force Reply con ancla segura (soporta asuntos con [corchetes])
  const anchored = replyMsg.match(/^\[([^\]]+)\]\[([\s\S]*)\]\[([^\]]*)\]\s*Escribe tu respuesta abajo:/);
  if (anchored) {
    return construirMeta(anchored[1], anchored[2], anchored[3]);
  }
  const legacy = replyMsg.match(/^\[([^\]]+)\]\[([\s\S]*)\]\[([^\]]*)\]/);
  if (legacy) {
    return construirMeta(legacy[1], legacy[2], legacy[3]);
  }

  // 2) Swipe-reply directo sobre una tarjeta de correo entrante
  const replyToMatch = replyMsg.match(/^Responder a:\s*(.+)$/m);
  const fromMatch = replyMsg.match(/^De:\s*(.+)$/m);
  const subjectMatch = replyMsg.match(/^Asunto:\s*(.+)$/m);
  if ((replyToMatch || fromMatch) && subjectMatch) {
    const refMatch = replyMsg.match(/^Ref:\s*(.+)$/m);
    const toEmail = extraerCorreoPuro(replyToMatch ? replyToMatch[1] : fromMatch[1]);
    return construirMeta(toEmail, subjectMatch[1], refMatch ? refMatch[1] : "");
  }
  return null;
}

async function enviarMensajeTelegram(botToken, payload) {
  const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (resp && resp.ok === false && payload.parse_mode) {
    const plano = String(payload.text || "").replace(/<[^>]+>/g, "").slice(0, 3900);
    await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: payload.chat_id,
        text: plano,
        ...(payload.reply_to_message_id ? { reply_to_message_id: payload.reply_to_message_id } : {}),
      }),
    });
  }
  return resp;
}

async function enviarBrevo(apiKey, payload) {
  if (!apiKey) {
    return { ok: false, status: 0, detail: "BREVO_API_KEY no configurada" };
  }
  const resp = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      accept: "application/json",
      "api-key": apiKey,
      "content-type": "application/json",
    },
    body: JSON.stringify(payload),
  });
  if (resp.ok) {
    return { ok: true, status: resp.status || 200, detail: "" };
  }
  let detail = "";
  try {
    const errText = await resp.text();
    try {
      const parsed = JSON.parse(errText);
      detail = parsed.message || parsed.code || errText;
    } catch {
      detail = errText;
    }
  } catch {
    detail = "";
  }
  return { ok: false, status: resp.status || 500, detail: String(detail || "").slice(0, 180) };
}

async function descargarAdjuntoTelegram(botToken, msg) {
  let fileId = null;
  let filename = "adjunto";
  let fileSize = 0;

  if (msg.document && msg.document.file_id) {
    fileId = msg.document.file_id;
    filename = msg.document.file_name || "adjunto";
    fileSize = msg.document.file_size || 0;
  } else if (Array.isArray(msg.photo) && msg.photo.length > 0) {
    const foto = msg.photo[msg.photo.length - 1];
    fileId = foto.file_id;
    filename = "foto_telegram.jpg";
    fileSize = foto.file_size || 0;
  }

  if (!fileId) return null;
  if (fileSize > MAX_OUTBOUND_ATT_BYTES) {
    return { error: "⚠️ El archivo adjunto supera el límite de 10 MB." };
  }

  try {
    const infoRes = await fetch(`https://api.telegram.org/bot${botToken}/getFile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file_id: fileId }),
    });
    if (!infoRes.ok) {
      return { error: "⚠️ No se pudo consultar el adjunto en Telegram." };
    }
    const infoJson = await infoRes.json();
    const filePath = infoJson?.result?.file_path;
    if (!filePath) {
      return { error: "⚠️ Telegram no devolvió la ruta del archivo adjunto." };
    }

    const dlRes = await fetch(`https://api.telegram.org/file/bot${botToken}/${filePath}`);
    if (!dlRes.ok) {
      return { error: "⚠️ No se pudo descargar el adjunto desde Telegram." };
    }
    const bytes = new Uint8Array(await dlRes.arrayBuffer());
    if (bytes.length === 0) return null;
    if (bytes.length > MAX_OUTBOUND_ATT_BYTES) {
      return { error: "⚠️ El archivo adjunto supera el límite de 10 MB." };
    }
    return { name: sanitizarNombreArchivo(filename, "adjunto"), content: bytesABase64(bytes) };
  } catch {
    return { error: "⚠️ Error descargando el adjunto desde Telegram." };
  }
}

function ejecutarLuxJson(wasmModule, payloadObj) {
  const { stdout } = ejecutar(wasmModule, enmarcarPayloadLux(payloadObj));
  return JSON.parse(String(stdout || "").trim());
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

      const headerFrom = limpiarCabecera(message.headers.get("from") || message.from || "Desconocido");
      const headerReplyTo = limpiarCabecera(message.headers.get("reply-to") || "");
      const headerSubject = limpiarCabecera(message.headers.get("subject") || "Sin Asunto", 250) || "Sin Asunto";
      const messageId = sanitizarCabeceraLinea(
        message.headers.get("Message-ID") || message.headers.get("message-id") || "",
        250
      );
      // Solo la PRIMERA línea: el texto lo escribe Cloudflare, no el remitente.
      const authResults = sanitizarCabeceraLinea(message.headers.get("authentication-results") || "", 500);
      const pureEmail = extraerCorreoPuro(headerReplyTo || headerFrom, message.from || "");

      // Si el parser o el motor Lux fallan, NO se pierde el correo: se avisa en texto plano
      // y se sigue con el reenvío de respaldo (antes la excepción abortaba todo el handler).
      let mime;
      let resLux;
      try {
        const rawLeido = await leerBytesConLimite(message.raw, MAX_RAW_EMAIL_BYTES, true);
        const rawText = decoder.decode(rawLeido.bytes);
        mime = parsearMime(rawText, message.headers.get("content-type") || "");

        const cuerpoParaLux = (mime.plainBody || "").slice(0, 8000);
        const htmlParaLux =
          !cuerpoParaLux.trim() && mime.htmlBody ? prepararHtmlParaLux(mime.htmlBody) : "";

        resLux = ejecutarLuxJson(wasmModule, {
          accion: "correo_entrante",
          remitente: headerFrom,
          reply_to: headerReplyTo,
          asunto: headerSubject,
          cuerpo_plano: cuerpoParaLux,
          cuerpo_html: htmlParaLux,
          tiene_html: mime.htmlBody ? "true" : "false",
          auth_results: authResults,
          ref_id: messageId,
        });
      } catch (err) {
        console.log("Fallo procesando el correo entrante:", err && err.message ? err.message : err);
        try {
          await enviarMensajeTelegram(botToken, {
            chat_id: chatId,
            text:
              "⚠️ <b>Correo recibido, pero no se pudo procesar</b>\n" +
              `<b>De:</b> <code>${escaparHtml(headerFrom)}</code>\n` +
              `<b>Asunto:</b> <code>${escaparHtml(headerSubject)}</code>\n` +
              "Revisa la copia de respaldo.",
            parse_mode: "HTML",
          });
        } catch {
          console.log("Fallo al contactar Telegram.");
        }
        if (backupEmail) {
          try {
            await message.forward(backupEmail);
          } catch {
            console.log("Fallo el reenvío de respaldo tras error de procesamiento.");
          }
        }
        return;
      }

      const filasBotones = [];
      if (resLux.otp && resLux.otp.length > 0) {
        filasBotones.push([
          { text: `📋 Copiar código ${resLux.otp}`, copy_text: { text: resLux.otp } },
        ]);
      }
      filasBotones.push([
        { text: "✍️ Responder", callback_data: "reply" },
        { text: "🗑️ Ignorar", callback_data: "ignore" },
      ]);
      const keyboard = { inline_keyboard: filasBotones };

      try {
        await enviarMensajeTelegram(botToken, {
          chat_id: chatId,
          text: resLux.telegram_html,
          parse_mode: "HTML",
          reply_markup: keyboard,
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
          const capLux = ejecutarLuxJson(wasmModule, { accion: "escapar_adjunto", nombre: att.filename });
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

            const brevoFallback = await enviarBrevo(env.BREVO_API_KEY, fallbackPayload);
            fallbackOk = brevoFallback.ok;
          } catch {
            fallbackOk = false;
          }
        }

        const statusNotice = fallbackOk
          ? `🔄 <b>Reenvío DMARC Recuperado</b>\nCloudflare bloqueó el reenvío nativo de <code>${resLux.safe_from}</code>, pero se entregó exitosamente una copia de respaldo a <code>${escaparHtml(backupEmail)}</code> vía Brevo SMTP.`
          : `⚠️ <b>Error Crítico de Reenvío</b>\nNo se pudo entregar la copia a <code>${escaparHtml(backupEmail)}</code> ni por Cloudflare ni por el fallback de Brevo.`;

        await enviarMensajeTelegram(botToken, {
          chat_id: chatId,
          text: statusNotice,
          parse_mode: "HTML",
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

      const webhookSecret = typeof env.TELEGRAM_WEBHOOK_SECRET === "string"
        ? env.TELEGRAM_WEBHOOK_SECRET
        : "";
      if (!webhookSecret.trim()) {
        return new Response("TELEGRAM_WEBHOOK_SECRET no configurado", { status: 503 });
      }

      const tokenHeader = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
      if (!compararSecretoSeguro(tokenHeader, webhookSecret)) {
        return new Response("Firma de webhook inválida", { status: 401 });
      }

      const botToken = typeof env.TELEGRAM_BOT_TOKEN === "string" ? env.TELEGRAM_BOT_TOKEN.trim() : "";
      const chatId = env.TELEGRAM_CHAT_ID != null ? String(env.TELEGRAM_CHAT_ID).trim() : "";
      if (!botToken || !chatId) {
        return new Response("Configuración de Telegram incompleta", { status: 503 });
      }
      const senderEmail = env.SENDER_EMAIL || "noreply@example.com";

      const contentLength = Number(request.headers.get("content-length"));
      if (Number.isFinite(contentLength) && contentLength > MAX_WEBHOOK_BYTES) {
        return new Response("Payload demasiado grande", { status: 413 });
      }

      try {
        const cuerpoWebhook = await leerBytesConLimite(request, MAX_WEBHOOK_BYTES, false);
        if (cuerpoWebhook.exceeded) {
          return new Response("Payload demasiado grande", { status: 413 });
        }
        let payload;
        try {
          payload = JSON.parse(decoder.decode(cuerpoWebhook.bytes));
        } catch {
          return new Response("JSON inválido", { status: 400 });
        }
        if (!payload || typeof payload !== "object") {
          return new Response("JSON inválido", { status: 400 });
        }

        // 1. INTERCEPTOR DE BOTONES (Callback Queries)
        if (payload.callback_query) {
          const cb = payload.callback_query;
          const data = cb.data || "";
          const cbChatId = String(cb.message?.chat?.id ?? "");

          if (cbChatId !== chatId || !esUsuarioTelegramAutorizado(env, chatId, cb.from)) {
            return new Response("No autorizado", { status: 403 });
          }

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
            const replyToMatch = originalText.match(/^Responder a:\s*(.+)$/m);
            const fromMatch = originalText.match(/^De:\s*(.+)$/m);
            const targetEmail = data.startsWith("reply|")
              ? data.slice(6).trim()
              : extraerCorreoPuro(replyToMatch ? replyToMatch[1] : fromMatch ? fromMatch[1] : "");

            const subjectMatch = originalText.match(/^Asunto:\s*(.+)$/m);
            const originalSubject = subjectMatch ? subjectMatch[1].trim() : "Sin Asunto";
            const refMatch = originalText.match(/^Ref:\s*(.+)$/m);
            const originalMessageId = refMatch ? refMatch[1].trim().replace(/[\[\]]/g, "") : "";

            if (esCorreoValido(targetEmail)) {
              const resLux = ejecutarLuxJson(wasmModule, {
                accion: "formatear_respuesta",
                asunto: sanitizarCabeceraLinea(originalSubject, 250) || "Sin Asunto",
                texto: "",
              });

              await enviarMensajeTelegram(botToken, {
                chat_id: cbChatId,
                text: `[${targetEmail}][${resLux.asunto_respuesta}][${sanitizarCabeceraLinea(originalMessageId, 250)}] Escribe tu respuesta abajo:`,
                reply_markup: { force_reply: true, selective: true },
              });
            }
          }

          await fetch(`https://api.telegram.org/bot${botToken}/answerCallbackQuery`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ callback_query_id: cb.id }),
          });
          return new Response("OK", { status: 200 });
        }

        // 2. INTERCEPTOR DE MENSAJES (Texto, Force Reply, Swipe-Reply y Adjuntos)
        if (payload.message) {
          const msg = payload.message;
          const reqChatId = String(msg.chat?.id ?? "");
          const text = msg.text || msg.caption || "";
          const tieneAdjunto = Boolean(msg.document || (Array.isArray(msg.photo) && msg.photo.length > 0));

          if (reqChatId !== chatId || !esUsuarioTelegramAutorizado(env, chatId, msg.from)) {
            return new Response("No autorizado", { status: 403 });
          }
          if (!text && !tieneAdjunto) return new Response("OK", { status: 200 });

          // 2.1 Respuesta Nativa (Force Reply o Swipe-Reply directo sobre tarjeta del bot)
          if (msg.reply_to_message && esMensajeDelBot(msg.reply_to_message.from, botToken)) {
            const replyMsg = msg.reply_to_message.text || "";
            const meta = extraerMetaRespuesta(replyMsg);
            if (meta) {
              let adjunto = null;
              if (tieneAdjunto) {
                adjunto = await descargarAdjuntoTelegram(botToken, msg);
                if (adjunto?.error) {
                  await enviarMensajeTelegram(botToken, {
                    chat_id: chatId,
                    text: adjunto.error,
                    reply_to_message_id: msg.message_id,
                  });
                  return new Response("OK", { status: 200 });
                }
              }

              const cuerpoTexto = text.trim() || (adjunto ? `Adjunto enviado: ${adjunto.name}` : "");
              const resLux = ejecutarLuxJson(wasmModule, {
                accion: "formatear_respuesta",
                asunto: meta.subject,
                texto: cuerpoTexto,
              });

              const brevoPayload = {
                sender: { name: env.SENDER_NAME || "lux-mail", email: senderEmail },
                to: [{ email: meta.toEmail }],
                subject: resLux.asunto_respuesta,
                htmlContent: resLux.html_cuerpo,
              };

              if (meta.msgId && meta.msgId.length > 0) {
                brevoPayload.headers = {
                  "In-Reply-To": meta.msgId,
                  References: meta.msgId,
                };
              }
              if (adjunto) {
                brevoPayload.attachment = [{ name: adjunto.name, content: adjunto.content }];
              }

              const brevoRes = await enviarBrevo(env.BREVO_API_KEY, brevoPayload);
              const sufijoAdj = adjunto ? ` (con adjunto ${adjunto.name})` : "";
              const replyFeedback = brevoRes.ok
                ? `✅ Respuesta enlazada al hilo de ${meta.toEmail}${sufijoAdj}`
                : `❌ Error en API de Brevo (HTTP ${brevoRes.status})${brevoRes.detail ? `: ${brevoRes.detail}` : ". Verifica tu BREVO_API_KEY."}`;

              await enviarMensajeTelegram(botToken, {
                chat_id: chatId,
                text: replyFeedback,
                reply_to_message_id: msg.message_id,
              });
              return new Response("OK", { status: 200 });
            }
          }

          // 2.2 Comando /ayuda
          if (text.trim() === "/ayuda" || text.trim() === "/start") {
            await enviarMensajeTelegram(botToken, {
              chat_id: chatId,
              text: "⚡ <b>lux-mail activo</b> (Motor Lux WASM)\n\n• <b>Enviar correo:</b> <code>/enviar destino@dominio.com Asunto | Mensaje</code> (acepta archivo/foto con caption)\n• <b>Responder hilo:</b> desliza (<i>reply</i>) sobre el correo o pulsa ✍️ <i>Responder</i>.",
              parse_mode: "HTML",
            });
            return new Response("OK", { status: 200 });
          }

          // 2.3 Comando /enviar (texto o caption con adjunto)
          if (text.startsWith("/enviar")) {
            const resLux = ejecutarLuxJson(wasmModule, {
              accion: "comando_enviar",
              texto: text,
            });

            // Doble validación: el motor Lux es laxo con el destinatario; aquí se exige RFC-ish estricto.
            if (resLux.ok === "true" && !esCorreoValido(resLux.para)) {
              resLux.ok = "false";
              resLux.error = "⚠️ <b>Correo destino inválido.</b>\nEjemplo: <code>/enviar usuario@dominio.com Asunto | Mensaje</code>";
            }
            if (resLux.ok !== "true") {
              await enviarMensajeTelegram(botToken, {
                chat_id: chatId,
                text: resLux.error,
                parse_mode: "HTML",
              });
              return new Response("OK", { status: 200 });
            }

            let adjunto = null;
            if (tieneAdjunto) {
              adjunto = await descargarAdjuntoTelegram(botToken, msg);
              if (adjunto?.error) {
                await enviarMensajeTelegram(botToken, {
                  chat_id: chatId,
                  text: adjunto.error,
                  reply_to_message_id: msg.message_id,
                });
                return new Response("OK", { status: 200 });
              }
            }

            const brevoPayload = {
              sender: { name: env.PANEL_SENDER_NAME || "lux-mail Panel", email: senderEmail },
              to: [{ email: resLux.para }],
              subject: resLux.asunto,
              htmlContent: resLux.html_cuerpo,
            };
            if (adjunto) {
              brevoPayload.attachment = [{ name: adjunto.name, content: adjunto.content }];
            }

            const brevoRes = await enviarBrevo(env.BREVO_API_KEY, brevoPayload);
            const sufijoAdj = adjunto ? ` (con adjunto ${adjunto.name})` : "";
            const replyMessage = brevoRes.ok
              ? `✅ Correo nuevo enviado a ${resLux.para}${sufijoAdj}`
              : `❌ Error en API de Brevo (HTTP ${brevoRes.status})${brevoRes.detail ? `: ${brevoRes.detail}` : "."}`;

            await enviarMensajeTelegram(botToken, {
              chat_id: chatId,
              text: replyMessage,
            });
          }
        }

        return new Response("OK", { status: 200 });
      } catch (err) {
        // Importante: NO devolver 5xx. Telegram reintenta toda actualización que no recibe 2xx,
        // y si el correo ya salió por Brevo antes del fallo, el reintento lo enviaría DOS veces.
        console.log("Error procesando webhook:", err && err.message ? err.message : err);
        try {
          await enviarMensajeTelegram(botToken, {
            chat_id: chatId,
            text: "❌ Error interno procesando tu mensaje. Verifica si la acción se completó antes de reintentar.",
          });
        } catch {
          /* sin más recursos: se registra y se responde 200 igualmente */
        }
        return new Response("OK", { status: 200 });
      }
    },
  };
}

