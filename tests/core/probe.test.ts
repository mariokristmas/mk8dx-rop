import * as assert from "node:assert/strict";
import { test } from "node:test";
import { TYPE2_MAGIC } from "../../src/core/constants.ts";
import {
  buildProbePackets,
  classifyProbeReply,
  probePlaintextType3,
  type ProbeOptions,
  type ProbeSocket
} from "../../src/core/probe.ts";
import type { ReceivedDatagram } from "../../src/core/udp.ts";
import { buildV304Type3Packet } from "../../src/versions/v304/packets.ts";

function piaReply(type: 1 | 2, length = 0x30): Buffer {
  const reply = Buffer.alloc(length);
  TYPE2_MAGIC.copy(reply, 0);
  reply[4] = type;
  return reply;
}

function datagram(data: Buffer, port = 0xc000): ReceivedDatagram {
  return {
    data,
    rinfo: { address: "127.0.0.1", port, family: "IPv4", size: data.length }
  };
}

class MockProbeSocket implements ProbeSocket {
  sent: Array<{ data: Buffer; port: number; host: string }> = [];
  bindCalls: Array<{ address: string; port: number }> = [];
  responses: Array<ReceivedDatagram | null> = [];
  closed = false;
  bindError: Error | null = null;
  address = "127.0.0.1:50000";

  async bind(address: string, port: number): Promise<void> {
    this.bindCalls.push({ address, port });
    if (this.bindError) {
      throw this.bindError;
    }
  }

  async send(data: Buffer, port: number, host: string): Promise<number> {
    this.sent.push({ data: Buffer.from(data), port, host });
    return data.length;
  }

  async recv(_timeoutMs: number): Promise<ReceivedDatagram | null> {
    if (this.closed) return null;
    return this.responses.length > 0 ? (this.responses.shift() ?? null) : null;
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  boundAddress(): string {
    return this.address;
  }
}

test("classifyProbeReply accepts only >=0x24 Pia magic/type 1 or 2 replies", () => {
  assert.deepEqual(classifyProbeReply(piaReply(2)), { pia: true, type: 2, length: 0x30 });
  assert.deepEqual(classifyProbeReply(piaReply(1, 0x24)), { pia: true, type: 1, length: 0x24 });
  assert.deepEqual(classifyProbeReply(piaReply(2, 0x23)), { pia: false, length: 0x23 });
  const wrongMagic = piaReply(2);
  wrongMagic[0] = 0x00;
  assert.deepEqual(classifyProbeReply(wrongMagic), { pia: false, length: 0x30 });
  const wrongType = piaReply(2);
  wrongType[4] = 3;
  assert.deepEqual(classifyProbeReply(wrongType), { pia: false, length: 0x30 });
  wrongType[4] = 0;
  assert.deepEqual(classifyProbeReply(wrongType), { pia: false, length: 0x30 });
  assert.deepEqual(classifyProbeReply(Buffer.alloc(0)), { pia: false, length: 0 });
});

test("buildProbePackets matches the 0x4c plaintext type-3 request vector for 0xc000..0xc003", () => {
  const packets = buildProbePackets("192.168.1.108");
  assert.equal(packets.length, 4);
  const ports = [0xc000, 0xc001, 0xc002, 0xc003];
  for (let i = 0; i < 4; i += 1) {
    const packet = packets[i];
    assert.equal(packet.length, 0x4c);
    assert.deepEqual(packet.subarray(0, 4), TYPE2_MAGIC);
    assert.equal(packet[4], 1);
    assert.deepEqual(packet.subarray(5, 0x24), Buffer.alloc(0x1f));
    assert.equal(packet[0x24], 0x01);
    assert.equal(packet.readUInt16BE(0x25), 0x10);
    assert.equal(packet.readUInt16BE(0x37), 0x4400);
    assert.equal(packet[0x3c], 3);
    assert.equal(packet.readUInt32BE(0x48), (0x016c << 16) | ports[i]);
    assert.deepEqual(packet, buildV304Type3Packet("192.168.1.108", ports[i]));
  }
});

function probeOptions(overrides: Partial<ProbeOptions> = {}): ProbeOptions {
  return {
    targetHost: "127.0.0.1",
    piaPort: 40000,
    victimLanIp: "192.168.1.108",
    sourceIp: "127.0.0.1",
    probeAttempts: 2,
    probeTimeoutMs: 1000,
    retryGapMs: 0,
    ...overrides
  };
}

test("probePlaintextType3: reply on attempt 1 returns v3 evidence and closes socket", async () => {
  const sockets: MockProbeSocket[] = [];
  let calls = 0;
  const result = await probePlaintextType3(
    probeOptions({
      createSocket: () => {
        calls += 1;
        const socket = new MockProbeSocket();
        socket.address = `127.0.0.1:${50000 + calls}`;
        socket.responses.push(datagram(piaReply(2), 0xc002));
        sockets.push(socket);
        return socket;
      }
    })
  );
  assert.equal(result.reply, true);
  assert.equal(result.type, 2);
  assert.equal(result.source, "127.0.0.1:49154");
  assert.equal(result.length, 0x30);
  assert.equal(result.attempts, 1);
  assert.equal(result.packetsSent, 4);
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].closed, true);
  // Ephemeral source port, not --port-a/--port-b; all 4 packets sent back-to-back.
  assert.deepEqual(sockets[0].bindCalls, [{ address: "127.0.0.1", port: 0 }]);
  assert.equal(sockets[0].sent.length, 4);
  assert.deepEqual(
    sockets[0].sent.map((entry) => entry.data),
    buildProbePackets("192.168.1.108")
  );
  for (const entry of sockets[0].sent) {
    assert.equal(entry.port, 40000);
    assert.equal(entry.host, "127.0.0.1");
  }
});

test("probePlaintextType3: malformed noise is ignored until timeout/deadline", async () => {
  const sockets: MockProbeSocket[] = [];
  const result = await probePlaintextType3(
    probeOptions({
      createSocket: () => {
        const socket = new MockProbeSocket();
        const wrongType = piaReply(2);
        wrongType[4] = 3;
        socket.responses.push(
          datagram(Buffer.alloc(0x10)),
          datagram(Buffer.concat([Buffer.from([1, 2, 3, 4]), Buffer.alloc(0x30)])),
          datagram(wrongType),
          datagram(piaReply(1))
        );
        sockets.push(socket);
        return socket;
      }
    })
  );
  assert.equal(result.reply, true);
  assert.equal(result.type, 1);
  assert.equal(result.attempts, 1);
  assert.equal(result.packetsSent, 4);
  assert.equal(sockets[0].closed, true);
});

test("probePlaintextType3: reply on attempt 2 uses a fresh socket; all silent => v4 candidate", async () => {
  const sockets: MockProbeSocket[] = [];
  let calls = 0;
  const result = await probePlaintextType3(
    probeOptions({
      createSocket: () => {
        calls += 1;
        const socket = new MockProbeSocket();
        if (calls === 2) {
          socket.responses.push(datagram(piaReply(2)));
        }
        sockets.push(socket);
        return socket;
      }
    })
  );
  assert.equal(result.reply, true);
  assert.equal(result.attempts, 2);
  assert.equal(result.packetsSent, 8);
  assert.equal(sockets.length, 2);
  assert.equal(sockets[0].closed, true);
  assert.equal(sockets[1].closed, true);
  assert.equal(sockets[0].sent.length, 4);
  assert.equal(sockets[1].sent.length, 4);

  const silentSockets: MockProbeSocket[] = [];
  const silent = await probePlaintextType3(
    probeOptions({
      probeAttempts: 2,
      createSocket: () => {
        const socket = new MockProbeSocket();
        socket.responses.push(datagram(Buffer.alloc(0x30)));
        silentSockets.push(socket);
        return socket;
      }
    })
  );
  assert.equal(silent.reply, false);
  assert.equal(silent.type, undefined);
  assert.equal(silent.source, undefined);
  assert.equal(silent.attempts, 2);
  assert.equal(silent.packetsSent, 8);
  assert.equal(silentSockets.length, 2);
  assert.ok(silentSockets.every((socket) => socket.closed));
});

test("probePlaintextType3: bind failure rejects and closes socket", async () => {
  const socket = new MockProbeSocket();
  socket.bindError = new Error("address in use");
  await assert.rejects(
    () =>
      probePlaintextType3(
        probeOptions({
          createSocket: () => socket
        })
      ),
    /Failed to bind auto probe UDP socket/
  );
  assert.equal(socket.closed, true);
  assert.equal(socket.sent.length, 0);
});

test("probePlaintextType3: ephemeral bind retries if it lands on portA/portB", async () => {
  const sockets: MockProbeSocket[] = [];
  const result = await probePlaintextType3(
    probeOptions({
      portA: 45123,
      portB: 45124,
      probeAttempts: 1,
      createSocket: () => {
        const socket = new MockProbeSocket();
        socket.address = sockets.length === 0 ? "127.0.0.1:45123" : "127.0.0.1:50001";
        if (sockets.length === 1) {
          socket.responses.push(datagram(piaReply(2)));
        }
        sockets.push(socket);
        return socket;
      }
    })
  );
  assert.equal(result.reply, true);
  assert.equal(sockets.length, 2);
  assert.equal(sockets[0].closed, true);
  assert.equal(sockets[0].sent.length, 0);
  assert.equal(sockets[1].sent.length, 4);
  assert.equal(sockets[1].closed, true);
});
