# lux-mail

Puente bidireccional **Cloudflare Email Routing ↔ Telegram** impulsado por **[Lux v4.5.0](https://github.com/carc3lt1/lux-carc)** compilado a WebAssembly (`dist/edge.wasm`).

## Características
- **Motor puro en Lux (`src/motor.lux`, 0 imports):** extractor HTML con descarte de `<style>`/`<script>`/comentarios y entidades, recorte de hilos citados, detección OTP/2FA endurecida (ignora URLs/precios/fechas, soporta `482-915` y correos solo-HTML), verificación `SPF/DKIM/DMARC`, soporte `Reply-To` y parser de `/enviar`.
- **Puente WASI + Edge (`src/edge.lux`, `src/bridge.js`):** lectura multi-bloque UTF-8 sin límite de 1024 bytes, parser MIME recursivo con soporte `windows-1252`, botón OTP de 1 toque (`copy_text`), *swipe-reply* directo con preservación de hilos (`In-Reply-To`/`References`), adjuntos entrantes y salientes, firma de webhook (`X-Telegram-Bot-Api-Secret-Token`) y respaldo DMARC automático vía Brevo.
- **Integridad y manifiesto (`lux.toml`, `lux.sello`):** compilación declarativa con permisos mínimos (`consola,teclado`), sello criptográfico Ed25519 verificado contra clave pública anclada y auditoría estricta de imports WASI (`fd_write`, `fd_read`).
- **Despliegue automático endurecido:** GitHub Actions fijadas por SHA (`checkout@v7.0.1`, `setup-node@v7.2.0`), descarga de Lux `v4.5.0` validada por SHA-256, firma Ed25519 obligatoria (sin fallback efímero), pruebas unitarias en Lux + suite E2E en Node, auditoría WASI previa al despliegue y publicación en Cloudflare Workers con Wrangler fijado.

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
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID`
   - `TELEGRAM_WEBHOOK_SECRET` (cadena aleatoria)
   - `BREVO_API_KEY`
   - `SENDER_EMAIL` (tu correo verificado en Brevo)
   - `BACKUP_EMAIL` *(opcional, reenvío de respaldo)*
   - `SENDER_NAME`, `PANEL_SENDER_NAME`, `BACKUP_SENDER_NAME` *(opcionales)*
5. Registra el webhook firmado en Telegram:

~~~bash
curl -X POST "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://<TU_WORKER>.workers.dev","secret_token":"<TELEGRAM_WEBHOOK_SECRET>"}'
~~~

6. En **Cloudflare → Email Routing → Routing Rules**, apunta tu dirección al Worker `lux-mail`.

## Desarrollo y pruebas locales

~~~bash
# Compilar con lux.toml y correr pruebas Lux + Node
npm run check

# Compilar con sello Ed25519 y auditar el binario resultante
LUX_FIRMAR=1 ./build.sh
lux verificar dist/edge.wasm --clave-publica "<@HEX_CONFIABLE>"
lux inspeccionar dist/edge.wasm
~~~
