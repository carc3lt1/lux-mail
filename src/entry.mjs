import wasmModule from "../dist/edge.wasm";
import { crearWorker } from "./worker.mjs";

const worker = crearWorker(wasmModule);

export default {
  async fetch(request, env, ctx) {
    return worker.fetch(request, env, ctx);
  },
  async email(message, env, ctx) {
    if (worker.email) {
      return worker.email(message, env, ctx);
    }
  },
};
