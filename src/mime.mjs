// Utilidades MIME y tramado de entrada para módulos Lux Edge

const encoder = new TextEncoder();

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
export function compararSecretoSeguro(recibido, esperado) {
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

export function crearDecodificadorCharset(charset) {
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

export function decodificarCuerpoTexto(rawBody, headersNorm) {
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

export function separarCabecerasYCuerpo(bloque) {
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

export function extraerBoundary(headersUnfolded) {
  const m = headersUnfolded.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  return m ? (m[1] || m[2]).trim() : null;
}

export function dividirPorBoundary(body, boundary) {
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

export function bytesABase64(bytes) {
  let bin = "";
  const paso = 0x8000;
  for (let i = 0; i < bytes.length; i += paso) {
    bin += String.fromCharCode(...bytes.subarray(i, i + paso));
  }
  return btoa(bin);
}

export function prepararHtmlParaLux(html) {
  if (!html) return "";
  const sinRuido = html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(style|script|head)\b[^>]*>[\s\S]*?<\/\1>/gi, "");
  return sinRuido.slice(0, 16000);
}

export function sanitizarNombreArchivo(nombre, respaldo = "adjunto") {
  const limpio = String(nombre || "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/[\\/]+/g, "_")
    .replace(/\.\.+/g, ".")
    .trim()
    .slice(0, 120);
  if (!limpio || limpio === "." || limpio === "..") return respaldo;
  return limpio;
}

export function sanitizarCabeceraLinea(valor, maxLen = 300) {
  return String(valor || "")
    .replace(/[\r\n\x00-\x1f\x7f]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function esCorreoValido(correo) {
  if (typeof correo !== "string") return false;
  const limpio = correo.trim();
  if (limpio.length < 5 || limpio.length > 254 || /[\r\n\s]/.test(limpio)) return false;
  return /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(limpio);
}

export function esUsuarioTelegramAutorizado(env, chatId, fromUser) {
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

export async function leerBytesConLimite(bodyInput, maxBytes, truncar = false) {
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

export function enmarcarPayloadLux(payloadObj) {
  const json = JSON.stringify(payloadObj);
  return dividirEnBloquesUtf8(json, 800).join("\n") + "\n__FIN__\n";
}
