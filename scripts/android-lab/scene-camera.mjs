// scripts/android-lab/scene-camera.mjs — 실험실 에뮬레이터의 가상 장면 카메라를 옮기고 돌린다(spec/09 §2.6, spec/15 §16 P0-16).
// 2026-12-13 A7-15: 창 없는 실험실은 가상 장면의 시점을 마우스로 옮기지 못해 포스터의 QR이 카메라에 들어오지 않았다(A7-3).
// 에뮬레이터의 gRPC(SDK의 emulator_controller.proto)를 127.0.0.1의 그 포트로만 부른다:
//   macro <파일>  기기 자세를 처음(위치·회전 0)으로 되돌린 뒤 SDK의 녹화 매크로(emulator\resources\macros, 예: Walk_to_image_room —
//                 포스터가 있는 방으로 걷기)의 기기 자세 사건(setPhysicalModel)을 녹화된 간격대로 다시 보낸다. 매크로는 속도로 걸으므로
//                 처음으로 되돌리지 않으면 다시 돌 때마다 더 멀리 간다(벽 밖은 검은 화면).
//   turn <x> <y>  가상 장면 카메라를 지금 방향에서 x·y축으로 그 라디안만큼 돌린다(rotateVirtualSceneCamera; 카메라가 열려 있을 때만).
// Node 내장 모듈(http2)만 쓰고, 토큰은 에뮬레이터가 쓴 발견 파일(TEMP\avd\running\pid_*.ini의 grpc.token)에서 읽어 머리글로만
// 보내며 출력하지 않는다. 안쪽 망·앱은 건드리지 않는다.
// 사용(android-lab.ps1 camera 동작이 부른다): node scene-camera.mjs <port> <발견 파일> macro <매크로 파일>
//                                            node scene-camera.mjs <port> <발견 파일> turn <x rad> <y rad>
import fs from "node:fs";
import http2 from "node:http2";
import { pathToFileURL } from "node:url";

const SERVICE = "/android.emulation.control.EmulatorController/";
/** A macro event's field that holds a `PhysicalModelValue` (the SDK's recorded events). */
const PHYSICAL_MODEL_FIELD = 50;
/** `PhysicalModelValue` targets (emulator_controller.proto): the device pose a macro walks from. */
const POSITION = 0;
const ROTATION = 1;
/** The most events and the longest replay taken from a macro file. */
export const MACRO_EVENTS_MAX = 20_000;
export const MACRO_MS_MAX = 120_000;

// One float field (wire type 5) of a protobuf message: tag, then 4 bytes little-endian.
export function floatFields(values) {
  const parts = [];
  values.forEach((value, index) => {
    const field = Buffer.alloc(5);
    field[0] = ((index + 1) << 3) | 5;
    field.writeFloatLE(value, 1);
    parts.push(field);
  });
  return Buffer.concat(parts);
}

// A gRPC message frame: no compression, the length big-endian, then the message.
export function grpcFrame(message) {
  const head = Buffer.alloc(5);
  head.writeUInt32BE(message.length, 1);
  return Buffer.concat([head, message]);
}

function varint(buffer, at) {
  let value = 0;
  let scale = 1;
  for (let i = 0; i < 10; i++) {
    if (at >= buffer.length) throw new Error("truncated varint");
    const byte = buffer[at++];
    value += (byte & 0x7f) * scale;
    scale *= 128;
    if (byte < 0x80) return [value, at];
  }
  throw new Error("long varint");
}

// The top-level fields of one protobuf message: [field, value] with a number (varint) or a Buffer (length-delimited).
export function protoFields(buffer) {
  const out = [];
  let at = 0;
  while (at < buffer.length) {
    let key;
    [key, at] = varint(buffer, at);
    const field = Math.floor(key / 8);
    const type = key & 7;
    if (type === 0) {
      let value;
      [value, at] = varint(buffer, at);
      out.push([field, value]);
    } else if (type === 2) {
      let length;
      [length, at] = varint(buffer, at);
      if (at + length > buffer.length) throw new Error("truncated field");
      out.push([field, buffer.subarray(at, at + length)]);
      at += length;
    } else if (type === 5) {
      at += 4;
    } else if (type === 1) {
      at += 8;
    } else {
      throw new Error(`wire type ${type}`);
    }
    if (at > buffer.length) throw new Error("truncated field");
  }
  return out;
}

// A `PhysicalModelValue` of `target` with `values` (packed floats in a ParameterValue).
export function physicalModel(target, values) {
  const data = Buffer.alloc(values.length * 4);
  values.forEach((value, index) => data.writeFloatLE(value, index * 4));
  const parameter = Buffer.concat([Buffer.from([0x0a, data.length]), data]);
  return Buffer.concat([Buffer.from([0x08, target, 0x1a, parameter.length]), parameter]);
}

// The physical-model events of an SDK macro file (4-byte big-endian length, then a recorded event: field 1 its delay in
// nanoseconds, field 50 a PhysicalModelValue): [{ delayMs, model }], bounded.
export function macroEvents(bytes) {
  const events = [];
  let totalMs = 0;
  for (let at = 0; at < bytes.length;) {
    if (at + 4 > bytes.length) throw new Error("truncated macro");
    const length = bytes.readUInt32BE(at);
    at += 4;
    if (at + length > bytes.length) throw new Error("truncated macro event");
    let delayMs = 0;
    let model = null;
    for (const [field, value] of protoFields(bytes.subarray(at, at + length))) {
      if (field === 1 && typeof value === "number") delayMs = value / 1e6;
      if (field === PHYSICAL_MODEL_FIELD && Buffer.isBuffer(value)) model = value;
    }
    at += length;
    totalMs += delayMs;
    if (model !== null) events.push({ delayMs, model });
    if (events.length > MACRO_EVENTS_MAX || totalMs > MACRO_MS_MAX) throw new Error("macro too long");
  }
  return events;
}

export function parseArgs(argv) {
  const [port, discovery, verb, ...rest] = argv;
  if (!/^\d{4,5}$/u.test(port ?? "") || !discovery) return null;
  if (verb === "macro" && rest.length === 1 && rest[0]) return { port: Number(port), discovery, verb, file: rest[0] };
  const numbers = rest.map(Number);
  if (verb === "turn" && numbers.length === 2 && numbers.every((n) => Number.isFinite(n) && Math.abs(n) <= Math.PI * 2)) {
    return { port: Number(port), discovery, verb, numbers };
  }
  return null;
}

// The `grpc.token` of an emulator discovery file whose `grpc.port` is `port`; null otherwise.
export function tokenOf(text, port) {
  const values = new Map();
  for (const line of text.split(/\r?\n/u)) {
    const at = line.indexOf("=");
    if (at > 0) values.set(line.slice(0, at).trim(), line.slice(at + 1).trim());
  }
  const token = values.get("grpc.token");
  return values.get("grpc.port") === String(port) && token ? token : null;
}

function call(session, token, method, message) {
  return new Promise((resolve, reject) => {
    const stream = session.request({
      ":method": "POST", ":path": SERVICE + method, "content-type": "application/grpc", te: "trailers", authorization: `Bearer ${token}`,
    });
    let status = null;
    stream.on("response", (headers) => { if (headers["grpc-status"] !== undefined) status = headers["grpc-status"]; });
    stream.on("trailers", (headers) => { if (headers["grpc-status"] !== undefined) status = headers["grpc-status"]; });
    stream.on("data", () => {});
    stream.on("error", reject);
    stream.on("end", () => (status === "0" ? resolve() : reject(new Error(`${method}: grpc-status ${status}`))));
    stream.end(grpcFrame(message));
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args === null) { console.error("scene-camera: bad arguments"); process.exit(2); }
  const token = tokenOf(fs.readFileSync(args.discovery, "utf8"), args.port);
  if (token === null) { console.error("scene-camera: no grpc.token for this port in the discovery file"); process.exit(1); }
  const events = args.verb === "macro" ? macroEvents(fs.readFileSync(args.file)) : [];
  const session = http2.connect(`http://127.0.0.1:${args.port}`);
  session.on("error", (error) => { console.error(`scene-camera: ${error.message}`); process.exit(1); });
  try {
    if (args.verb === "turn") {
      await call(session, token, "rotateVirtualSceneCamera", floatFields([args.numbers[0], args.numbers[1], 0]));
      console.log(`scene-camera: turn ${args.numbers.join(" ")} ok`);
    } else {
      await call(session, token, "setPhysicalModel", physicalModel(POSITION, [0, 0, 0]));
      await call(session, token, "setPhysicalModel", physicalModel(ROTATION, [0, 0, 0]));
      const start = Date.now();
      let due = 0;
      for (const event of events) {
        due += event.delayMs;
        const wait = start + due - Date.now();
        if (wait > 0) await new Promise((done) => setTimeout(done, wait));
        await call(session, token, "setPhysicalModel", event.model);
      }
      console.log(`scene-camera: home, then macro ${events.length} events in ${Date.now() - start} ms ok`);
    }
  } catch (error) {
    console.error(`scene-camera: ${error.message}`);
    process.exitCode = 1;
  } finally {
    session.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
