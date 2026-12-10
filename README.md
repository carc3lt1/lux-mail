# lux-mail

Puente bidireccional **Cloudflare Email Routing ↔ Telegram** impulsado por **[Lux v4.4.1](https://github.com/carc3lt1/lux-carc)** compilado a WebAssembly (`dist/edge.wasm`).

## Características
- **Motor puro en Lux (`src/motor.lux`, 0 imports):** extractor HTML con descarte de `<style>`/`<script>`/comentarios y entidades, recorte de hilos citados, detección OTP/2FA endurecida (ignora URLs/precios/fechas, soporta `482-915` y correos solo-HTML), verificación `SPF/DKIM/DMARC`, soporte `Reply-To` y parser de `/enviar`.
- **Puente WASI + Edge (`src/edge.lux`, `src/bridge.js`):** lectura multi-bloque UTF-8 sin límite de 1024 bytes, parser MIME recursivo con soporte `windows-1252`, botón OTP de 1 toque (`copy_text`), *swipe-reply* directo con preservación de hilos (`In-Reply-To`/`References`), adjuntos entrantes y salientes, firma de webhook (`X-Telegram-Bot-Api-Secret-Token`) y respaldo DMARC automático vía Brevo.
- **Despliegue automático:** GitHub Actions descarga Lux `v4.4.1`, compila `edge.wasm`, ejecuta pruebas unitarias en Lux + suite E2E en Node y publica en Cloudflare Workers.

## Despliegue rápido (Fork)

1. Haz **Fork** de este repositorio.
2. En **GitHub → Settings → Secrets and variables → Actions**, crea:
   - `CLOUDFLARE_API_TOKEN` (plantilla *Edit Cloudflare Workers*)
   - `CLOUDFLARE_ACCOUNT_ID` (32 caracteres hexadecimales)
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
npm run check
~~~
