# lux-mail

Puente bidireccional **Cloudflare Email Routing ↔ Telegram** impulsado por **[Lux v5.0.1](https://github.com/carc3lt1/lux-carc)** compilado a WebAssembly (`dist/edge.wasm`).

## Características
- **Motor puro en Lux (`src/motor.lux`, 0 imports):** extractor HTML con descarte de `<style>`/`<script>`/comentarios y entidades, recorte de hilos citados, detección OTP/2FA endurecida (ignora URLs/precios/fechas, soporta `482-915` y correos solo-HTML), verificación `SPF/DKIM/DMARC` (la insignia ✅ exige `dmarc=pass`), soporte `Reply-To` y parser de `/enviar`.
- **Puente WASI + Edge endurecido (`src/edge.lux`, `src/worker.mjs`, `src/mime.mjs`; el puente WASI `dist/edge.mjs` lo genera Lux con `--target edge`):** lectura multi-bloque UTF-8, validación de descriptores/límites de memoria WASI, parser MIME recursivo con límites globales (`64` partes, `10` adjuntos, `15 MB` acumulados) y sanitización de nombres, botón OTP de 1 toque (`copy_text`), *swipe-reply* directo con preservación de hilos (`In-Reply-To`/`References`), adjuntos entrantes/salientes, webhook *fail-closed* con firma (`X-Telegram-Bot-Api-Secret-Token`), límite de payload (`128 KB`), validación de usuario (`from.id`) y origen bot en respuestas, y respaldo DMARC automático vía Brevo.
- **Integridad y manifiesto (`lux.toml`, `lux.sello`):** compilación declarativa con permisos mínimos (`consola,teclado`), sello criptográfico Ed25519 verificado contra clave pública anclada y auditoría estricta de imports WASI (`fd_write`, `fd_read`).
- **Despliegue automático endurecido:** GitHub Actions fijadas por SHA con `timeout-minutes: 10`, descarga de Lux `v5.0.1` validada por SHA-256 (hash fijado en el workflow), clave Ed25519 aislada con borrado automático, 11 pruebas unitarias en Lux + 16 pruebas E2E en Node, auditoría WASI, atestación oficial **SLSA v1** vía Sigstore (`actions/attest-build-provenance`) y despliegue reproducible en Cloudflare Workers con Wrangler bloqueado en `package-lock.json`.

## Despliegue rápido (Fork)

1. Haz **Fork** de este repositorio.
2. En **GitHub → Settings → Secrets and variables → Actions**, configura:
   - **Secrets:**
     - `CLOUDFLARE_API_TOKEN` (plantilla *Edit Cloudflare Workers*)
     - `CLOUDFLARE_ACCOUNT_ID` (32 caracteres hexadecimales)
     - `LUX_CLAVE_FIRMA_B64` (clave privada Ed25519 `identidad.key` codificada en Base64 en una línea)
   - **Variables:**
     - `LUX_TRUSTED_PUBKEY` (ID público `@<64_hex>` correspondiente a la clave de CI)

   > El pipeline opera en modo *fail-closed*: si falta `LUX_CLAVE_FIRMA_B64` o `LUX_TRUSTED_PUBKEY`, el despliegue se detiene. Para generar una identidad dedicada de CI y registrarla con `gh`:

~~~bash
(
  set -euo pipefail; umask 077; TMP_CI="$(mktemp -d)"; trap 'rm -rf "$TMP_CI"' EXIT
  HOME="$TMP_CI" XDG_CONFIG_HOME="$TMP_CI/.config" XDG_DATA_HOME="$TMP_CI/.local/share" lux identidad crear
  KEY_FILE="$(find "$TMP_CI" -type f -name 'identidad.key' | head -n 1)"
  PUB_ID="$(HOME="$TMP_CI" XDG_CONFIG_HOME="$TMP_CI/.config" XDG_DATA_HOME="$TMP_CI/.local/share" lux identidad mostrar | grep -oE '@[0-9a-f]{64}' | head -n 1)"
  base64 "$KEY_FILE" | tr -d '\n' | gh secret set LUX_CLAVE_FIRMA_B64
  gh variable set LUX_TRUSTED_PUBKEY --body "$PUB_ID"
)
~~~

3. Ejecuta el workflow **Deploy lux-mail** desde la pestaña *Actions*.
4. En **Cloudflare → Workers → `lux-mail` → Settings → Variables and Secrets**, configura:
   - **Obligatorios (Secretos):**
     - `TELEGRAM_BOT_TOKEN`
     - `TELEGRAM_CHAT_ID` (ID de tu chat privado o grupo)
     - `TELEGRAM_WEBHOOK_SECRET` (cadena aleatoria; obligatorio en modo *fail-closed*)
     - `BREVO_API_KEY`
     - `SENDER_EMAIL` (tu correo verificado en Brevo)
   - **Opcionales (pueden ser variables de Texto):**
     - `TELEGRAM_ALLOWED_USER_IDS` *(obligatorio si `TELEGRAM_CHAT_ID` es un grupo; lista de IDs numéricos separados por coma, ej. `123456789,987654321`)*
     - `SENDER_NAME` *(nombre visible al responder hilos desde Telegram; por defecto `lux-mail`)*
     - `PANEL_SENDER_NAME` *(nombre visible al enviar correos nuevos con `/enviar`; por defecto `lux-mail Panel`)*
     - `BACKUP_EMAIL` *(correo destino para reenvío de respaldo)*
     - `BACKUP_SENDER_NAME` *(nombre visible en respaldos DMARC vía Brevo)*
5. Registra el webhook firmado en Telegram:

~~~bash
curl -X POST "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://<TU_WORKER>.workers.dev","secret_token":"<TELEGRAM_WEBHOOK_SECRET>"}'
~~~

6. En **Cloudflare → Email Routing → Routing Rules**, apunta tu dirección al Worker `lux-mail`.

## Desarrollo y pruebas locales

~~~bash
# Compilar con lux.toml y correr pruebas Lux (11) + Node E2E (16)
npm run check

# Compilar con sello Ed25519 y auditar el binario resultante
LUX_FIRMAR=1 ./build.sh
lux verificar dist/edge.wasm --clave-publica "<@HEX_CONFIABLE>"
lux inspeccionar dist/edge.wasm
~~~

## Seguridad: qué garantiza y qué no

- **Quién puede operar el bot:** solo el chat `TELEGRAM_CHAT_ID` y, en grupos, los IDs de `TELEGRAM_ALLOWED_USER_IDS`. El webhook falla cerrado sin `TELEGRAM_WEBHOOK_SECRET`.
- **Respuestas a hilos:** el destinatario se lee del texto de la tarjeta que el propio bot envió. Las cabeceras del correo entrante (`From`, `Reply-To`, `Subject`) se aplanan a una sola línea antes de renderizarlas, para que un remitente no pueda fabricar líneas como `Responder a:`. Solo se aceptan respuestas sobre mensajes de **este** bot (el ID sale del token).
- **Insignia «Remitente verificado»:** depende de la cabecera `Authentication-Results` que añade Cloudflare; exige `dmarc=pass`. Con SPF/DKIM válidos pero sin DMARC muestra «Verificación parcial».
- **Sello Ed25519 (`lux.sello`):** se firma y verifica durante el despliegue; el Worker **no** lo comprueba en tiempo de ejecución. La procedencia verificable es la atestación SLSA (`gh attestation verify dist/edge.wasm --repo <tu-fork>`).
- **Errores del webhook:** tras autenticar la petición se responde siempre `200`, porque Telegram reintenta cualquier respuesta no 2xx y eso duplicaría correos ya enviados. El fallo se avisa por chat.
- **Límites:** correo entrante 20 MB, 64 partes MIME, 10 adjuntos (15 MB acumulados); adjunto saliente 10 MB; webhook 128 KB.
