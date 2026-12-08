import edgeWasm from "../dist/edge.wasm";
import { crearWorker } from "./bridge.js";

export default crearWorker(edgeWasm);
