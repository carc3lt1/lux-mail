#!/usr/bin/env bash
set -euo pipefail
LUX="${LUX:-$HOME/lux-compiler/target/debug/lux}"
"$LUX" probar src/motor.lux
"$LUX" compilar src/edge.lux dist/edge.wasm
"$LUX" inspeccionar dist/edge.wasm
