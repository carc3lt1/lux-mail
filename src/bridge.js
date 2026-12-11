const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");
const MAX_OUTBOUND_ATT_BYTES = 10 * 1024 * 1024;
const MAX_WASI_OUTPUT_BYTES = 1 * 1024 * 1024;
const MAX_WEBHOOK_BYTES = 128 * 1024;
const MAX_RAW_EMAIL_BYTES = 20 * 1024 * 1024;
const MAX_MIME_PARTS = 64;
const MAX_INBOUND_ATTACHMENTS = 10;
const MAX_INBOUND_ATT_BYTES = 10 * 1024 * 1024;
const MAX_INBOUND_TOTAL_ATT_BYTES = 15 * 1024 * 1024;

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
  let totalOutputBytes = 0;
  let memory;

  const instance = new WebAssembly.Instance(wasmModule, {
    wasi_snapshot_preview1: {
      fd_write(fd, iovs, iovsLen, nwritten) {
        if (fd !== 1 && fd !== 2) return 8; // WASI EBADF
        const memLen = memory.buffer.byteLength;
        if (iovs > memLen || iovsLen > 1024 || iovsLen * 8 > memLen - iovs || nwritten > memLen - 4) {
          return 21; // WASI EFAULT
        }
        const view = new DataView(memory.buffer);
        let written = 0;
        for (let i = 0; i < iovsLen; i++) {
          const ptr = view.getUint32(iovs + i * 8, true);
          const len = view.getUint32(iovs + i * 8 + 4, true);
          if (ptr > memLen || len > memLen - ptr) return 21;
          if (fd === 1) {
            totalOutputBytes += len;
            if (totalOutputBytes > MAX_WASI_OUTPUT_BYTES) {
              throw new Error("Salida WASI excede el límite permitido");
            }
            chunksSalida.push(new Uint8Array(memory.buffer.slice(ptr, ptr + len)));
          }
          written += len;
        }
        view.setUint32(nwritten, written, true);
        return 0;
      },
      fd_read(fd, iovs, iovsLen, nread) {
        if (fd !== 0) return 8; // WASI EBADF
        const memLen = memory.buffer.byteLength;
        if (iovs > memLen || iovsLen > 1024 || iovsLen * 8 > memLen - iovs || nread > memLen - 4) {
          return 21; // WASI EFAULT
        }
        const view = new DataView(memory.buffer);
        const memBytes = new Uint8Array(memory.buffer);
        let total = 0;
        for (let i = 0; i < iovsLen && inputPos < inputBuf.length; i++) {
          const ptr = view.getUint32(iovs + i * 8, true);
          const len = view.getUint32(iovs + i * 8 + 4, true);
          if (ptr > memLen || len > memLen - ptr) return 21;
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

function crearDecodificadorCharset(charset) {
  const cs = (charset || "utf-8").toLowerCase().trim();
  const nombre =
    cs === "iso-8859-1" || cs === "latin1" || cs === "windows-1252" || cs === "cp1252"
      ? "windows-1252"
      : "utf-8";
  try {
    return new TextDecoder(nombre);
  } catch {
    return new TextDecoder("utf-8");
  }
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
        return crearDecodificadorCharset(charset).decode(bytes);
      } catch {
        return match;
      }
    }
  );
}

function decodificarCuerpoTexto(rawBody, headersNorm) {
  const csMatch = headersNorm.match(/charset\s*=\s*"?([^";\s]+)"?/i);
  const dec = crearDecodificadorCharset(csMatch ? csMatch[1] : "utf-8");

  if (/content-transfer-encoding:\s*base64/i.test(headersNorm)) {
    try {
      const b64 = rawBody.replace(/[^A-Za-z0-9+/=]/g, "");
      const bin = atob(b64);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      return dec.decode(bytes);
    } catch {
      return rawBody;
    }
  }

  if (/content-transfer-encoding:\s*quoted-printable/i.test(headersNorm)) {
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

function dividirPorBoundary(body, boundary) {
  const esc = boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|\\r?\\n)--${esc}(--)?[ \\t]*(?:\\r?\\n|$)`, "g");
  const partes = [];
  let inicioParte = null;
  let m;

  while ((m = re.exec(body)) !== null) {
    if (inicioParte !== null) {
      partes.push(body.slice(inicioParte, m.index));
    }
    if (m[1] === "--") break;
    inicioParte = re.lastIndex;
  }
  return partes;
}

function bytesABase64(bytes) {
  let bin = "";
  const paso = 0x8000;
  for (let i = 0; i < bytes.length; i += paso) {
    bin += String.fromCharCode(...bytes.subarray(i, i + paso));
  }
  return btoa(bin);
}

function prepararHtmlParaLux(html) {
  if (!html) return "";
  const sinRuido = html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(style|script|head)\b[^>]*>[\s\S]*?<\/\1>/gi, "");
  return sinRuido.slice(0, 16000);
}

function sanitizarNombreArchivo(nombre, respaldo = "adjunto") {
  const limpio = String(nombre || "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/[\\/]+/g, "_")
    .replace(/\.\.+/g, ".")
    .trim()
    .slice(0, 120);
  if (!limpio || limpio === "." || limpio === "..") return respaldo;
  return limpio;
}

function sanitizarCabeceraLinea(valor, maxLen = 300) {
  return String(valor || "")
    .replace(/[\r\n\x00-\x1f\x7f]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function esCorreoValido(correo) {
  if (typeof correo !== "string") return false;
  const limpio = correo.trim();
  if (limpio.length < 5 || limpio.length > 254 || /[\r\n\s]/.test(limpio)) return false;
  return /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(limpio);
}

function esUsuarioTelegramAutorizado(env, chatId, fromUser) {
  const fromId = fromUser?.id != null ? String(fromUser.id).trim() : "";
  if (!fromId) return false;

  const listaRaw = typeof env.TELEGRAM_ALLOWED_USER_IDS === "string"
    ? env.TELEGRAM_ALLOWED_USER_IDS.trim()
    : "";
  if (listaRaw) {
    const permitidos = new Set(listaRaw.split(",").map((id) => id.trim()).filter(Boolean));
    return permitidos.has(fromId);
  }

  // En grupos o supergrupos (chat_id negativo) es obligatorio definir TELEGRAM_ALLOWED_USER_IDS
  if (chatId.startsWith("-")) return false;
  return fromId === chatId;
}

async function leerBytesConLimite(bodyInput, maxBytes, truncar = false) {
  const resp = bodyInput instanceof Request || bodyInput instanceof Response
    ? bodyInput
    : new Response(bodyInput);

  if (!resp.body || typeof resp.body.getReader !== "function") {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.length > maxBytes) {
      return truncar
        ? { bytes: buf.subarray(0, maxBytes), truncated: true, exceeded: false }
        : { bytes: null, truncated: false, exceeded: true };
    }
    return { bytes: buf, truncated: false, exceeded: false };
  }

  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (total + chunk.length > maxBytes) {
        if (truncar) {
          const restante = maxBytes - total;
          if (restante > 0) {
            chunks.push(chunk.subarray(0, restante));
            total += restante;
          }
          truncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        await reader.cancel().catch(() => {});
        return { bytes: null, truncated: false, exceeded: true };
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return { bytes: out, truncated, exceeded: false };
}

// Parser MIME recursivo con límites globales de profundidad, partes y tamaño acumulado
export function parsearMime(rawText, fallbackContentType = "") {
  const resultado = { plainBody: null, htmlBody: null, attachments: [] };
  let partesProcesadas = 0;
  let bytesAdjuntosAcumulados = 0;
  const maxB64Chars = Math.ceil((MAX_INBOUND_ATT_BYTES * 4) / 3) + 4;

  function recorrer(bloque, ctRespaldo = "", profundidad = 0) {
    if (profundidad > 8 || partesProcesadas >= MAX_MIME_PARTS) return;
    partesProcesadas++;

    const { rawHeaders, body } = separarCabecerasYCuerpo(bloque);
    const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, " ");
    const headersLower = unfolded.toLowerCase();
    const ctHeader = headersLower.includes("content-type:")
      ? headersLower
      : `${headersLower}\ncontent-type: ${ctRespaldo.toLowerCase()}`;

    const boundary = extraerBoundary(unfolded) || extraerBoundary(ctRespaldo);
    if (ctHeader.includes("multipart/") && boundary) {
      const partes = dividirPorBoundary(body, boundary);
      for (const p of partes) {
        if (partesProcesadas >= MAX_MIME_PARTS) break;
        const limpia = p.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
        if (limpia.length > 0) recorrer(limpia, "", profundidad + 1);
      }
      return;
    }

    const esAdjunto =
      /content-disposition:\s*attachment/i.test(headersLower) ||
      ((headersLower.includes("filename=") || headersLower.includes("filename*=") || headersLower.includes("name=")) &&
        !ctHeader.includes("content-type: text/plain") &&
        !ctHeader.includes("content-type: text/html") &&
        !ctHeader.includes("multipart/"));

    if (esAdjunto) {
      if (resultado.attachments.length >= MAX_INBOUND_ATTACHMENTS) return;

      const nombreRespaldo = `adjunto_${resultado.attachments.length + 1}`;
      let filename = nombreRespaldo;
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
      filename = sanitizarNombreArchivo(filename, nombreRespaldo);

      const ctMatch = ctHeader.match(/content-type:\s*([^;\s\r\n]+)/i);
      const contentType = ctMatch ? ctMatch[1].trim() : "application/octet-stream";

      let fileBytes = null;
      let b64Raw = null;

      if (/content-transfer-encoding:\s*base64/i.test(headersLower)) {
        try {
          b64Raw = body.replace(/[^A-Za-z0-9+/=]/g, "");
          if (b64Raw.length > 0 && b64Raw.length <= maxB64Chars) {
            const bin = atob(b64Raw);
            fileBytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
          }
        } catch {
          fileBytes = null;
        }
      } else {
        const decoded = decodificarCuerpoTexto(body, headersLower);
        fileBytes = encoder.encode(decoded);
        if (fileBytes.length > 0 && fileBytes.length <= MAX_INBOUND_ATT_BYTES) {
          b64Raw = bytesABase64(fileBytes);
        }
      }

      if (
        fileBytes &&
        fileBytes.length > 0 &&
        fileBytes.length <= MAX_INBOUND_ATT_BYTES &&
        bytesAdjuntosAcumulados + fileBytes.length <= MAX_INBOUND_TOTAL_ATT_BYTES
      ) {
        bytesAdjuntosAcumulados += fileBytes.length;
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
      const headerReplyTo = decodificarRfc2047(message.headers.get("reply-to") || "");
      const headerSubject = decodificarRfc2047(message.headers.get("subject") || "Sin Asunto");
      const messageId = message.headers.get("Message-ID") || message.headers.get("message-id") || "";
      const authResults = message.headers.get("authentication-results") || "";
      const pureEmail = extraerCorreoPuro(headerReplyTo || headerFrom, message.from || "");

      const rawLeido = await leerBytesConLimite(message.raw, MAX_RAW_EMAIL_BYTES, true);
      const rawText = decoder.decode(rawLeido.bytes);
      const mime = parsearMime(rawText, message.headers.get("content-type") || "");

      const cuerpoParaLux = (mime.plainBody || "").slice(0, 8000);
      const htmlParaLux =
        !cuerpoParaLux.trim() && mime.htmlBody ? prepararHtmlParaLux(mime.htmlBody) : "";

      const resLux = invocarLux(wasmModule, {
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

            const brevoFallback = await enviarBrevo(env.BREVO_API_KEY, fallbackPayload);
            fallbackOk = brevoFallback.ok;
          } catch {
            fallbackOk = false;
          }
        }

        const statusNotice = fallbackOk
          ? `🔄 <b>Reenvío DMARC Recuperado</b>\nCloudflare bloqueó el reenvío nativo de <code>${resLux.safe_from}</code>, pero se entregó exitosamente una copia de respaldo a <code>${backupEmail}</code> vía Brevo SMTP.`
          : `⚠️ <b>Error Crítico de Reenvío</b>\nNo se pudo entregar la copia a <code>${backupEmail}</code> ni por Cloudflare ni por el fallback de Brevo.`;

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
              const resLux = invocarLux(wasmModule, {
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
          if (msg.reply_to_message && msg.reply_to_message.from?.is_bot === true) {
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
              const resLux = invocarLux(wasmModule, {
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
            const resLux = invocarLux(wasmModule, {
              accion: "comando_enviar",
              texto: text,
            });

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
      } catch {
        return new Response("Error interno", { status: 500 });
      }
    },
  };
}
