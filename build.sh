#!/usr/bin/env bash
set -euo pipefail

if [ -z "${LUX:-}" ]; then
  if command -v lux >/dev/null 2>&1; then
    LUX="$(command -v lux)"
  elif [ -x "$HOME/.cargo/bin/lux" ]; then
    LUX="$HOME/.cargo/bin/lux"
  elif [ -x "$HOME/lux-compiler/target/release/lux" ]; then
    LUX="$HOME/lux-compiler/target/release/lux"
  else
    LUX="$HOME/lux-compiler/target/debug/lux"
  fi
fi

mkdir -p dist
"$LUX" probar src/motor.lux
"$LUX" compilar src/edge.lux -o dist/edge.wasm --target edge
"$LUX" construir --manifiesto lux.toml
"$LUX" verificar dist/edge.wasm
"$LUX" inspeccionar dist/edge.wasm
