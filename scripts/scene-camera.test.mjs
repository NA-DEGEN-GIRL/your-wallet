// scripts/android-lab/scene-camera.mjs의 순수 부분(2026-12-13 A7-15, spec/09 §2.6): gRPC 틀, 매크로 읽기, 토큰, 인자.
import assert from "node:assert/strict";
import test from "node:test";
import { MACRO_EVENTS_MAX, floatFields, grpcFrame, macroEvents, parseArgs, physicalModel, protoFields, tokenOf } from "./android-lab/scene-camera.mjs";

test("floats and frames are the protobuf and gRPC wire forms", () => {
  assert.deepEqual([...floatFields([0, -1])], [0x0d, 0, 0, 0, 0, 0x15, 0, 0, 0x80, 0xbf]);
  assert.deepEqual([...grpcFrame(Buffer.from([1, 2, 3]))], [0, 0, 0, 0, 3, 1, 2, 3]);
  const model = physicalModel(1, [1, 2, 3]);
  const fields = protoFields(model);
  assert.deepEqual(fields[0], [1, 1]);
  assert.equal(fields[1][0], 3);
  const values = protoFields(fields[1][1])[0][1];
  assert.deepEqual([values.readFloatLE(0), values.readFloatLE(4), values.readFloatLE(8)], [1, 2, 3]);
});

function event(delayNs, model) {
  const parts = [Buffer.from([0x08]), varint(delayNs)];
  if (model) parts.push(Buffer.from([0x92, 0x03, model.length]), model);
  const body = Buffer.concat(parts);
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}
function varint(value) {
  const out = [];
  let rest = value;
  while (rest >= 0x80) { out.push((rest % 0x80) | 0x80); rest = Math.floor(rest / 0x80); }
  out.push(rest);
  return Buffer.from(out);
}

test("a macro file gives its physical-model events with their delays, and nothing else", () => {
  const rotation = physicalModel(1, [0, 90, 0]);
  const bytes = Buffer.concat([event(0), event(10_000_000, rotation), event(20_000_000, physicalModel(8, [1, 0, 0]))]);
  const events = macroEvents(bytes);
  assert.equal(events.length, 2);
  assert.equal(events[0].delayMs, 10);
  assert.deepEqual([...events[0].model], [...rotation]);
  assert.equal(events[1].delayMs, 20);
  assert.throws(() => macroEvents(bytes.subarray(0, bytes.length - 1)), /truncated/u);
  assert.throws(() => macroEvents(Buffer.concat(Array.from({ length: MACRO_EVENTS_MAX + 1 }, () => event(0, rotation)))), /too long/u);
  assert.throws(() => macroEvents(event(121_000_000_000, rotation)), /too long/u);
});

test("the token is read only for the asked gRPC port", () => {
  const ini = "port.serial=5600\r\ngrpc.port=5739\r\ngrpc.token=abc=def\r\n";
  assert.equal(tokenOf(ini, 5739), "abc=def");
  assert.equal(tokenOf(ini, 8554), null);
  assert.equal(tokenOf("grpc.port=5739\n", 5739), null);
});

test("only the two verbs with their bounds are taken", () => {
  assert.deepEqual(parseArgs(["5739", "f.ini", "turn", "0", "-0.35"]), { port: 5739, discovery: "f.ini", verb: "turn", numbers: [0, -0.35] });
  assert.deepEqual(parseArgs(["5739", "f.ini", "macro", "m"]), { port: 5739, discovery: "f.ini", verb: "macro", file: "m" });
  for (const bad of [["5739", "f.ini", "turn", "0", "7"], ["5739", "f.ini", "turn", "0"], ["x", "f.ini", "turn", "0", "0"],
    ["5739", "f.ini", "move", "0", "0", "0", "1"], ["5739", "", "macro", "m"], ["5739", "f.ini", "macro"]]) {
    assert.equal(parseArgs(bad), null, bad.join(" "));
  }
});
