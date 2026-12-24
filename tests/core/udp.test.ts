import * as assert from "node:assert/strict";
import { test } from "node:test";
import { UdpSocket } from "../../src/core/udp.ts";

const HOST = "127.0.0.1";

function portOf(socket: UdpSocket): number {
  const addr = socket.socket.address() as { port: number } | string;
  if (typeof addr === "string") {
    throw new Error("UDP socket is not bound");
  }
  return addr.port;
}

async function bindPair(): Promise<{ a: UdpSocket; b: UdpSocket; aPort: number; bPort: number }> {
  const a = new UdpSocket();
  const b = new UdpSocket();
  await a.bind(HOST, 0);
  await b.bind(HOST, 0);
  return { a, b, aPort: portOf(a), bPort: portOf(b) };
}

test("UdpSocket round-trips a datagram and reports the source address", async () => {
  const { a, b, aPort, bPort } = await bindPair();
  try {
    const payload = Buffer.from("hello");
    const sent = await a.send(payload, bPort, HOST);
    assert.equal(sent, payload.length);
    const received = await b.recv(1000);
    assert.ok(received);
    assert.deepEqual(received.data, payload);
    assert.equal(received.rinfo.address, HOST);
    assert.equal(received.rinfo.port, aPort);
  } finally {
    await a.close();
    await b.close();
  }
});

test("UdpSocket recv resolves null on timeout", async () => {
  const socket = new UdpSocket();
  await socket.bind(HOST, 0);
  try {
    assert.equal(await socket.recv(50), null);
  } finally {
    await socket.close();
  }
});

test("UdpSocket buffers queued datagrams in order", async () => {
  const { a, b, bPort } = await bindPair();
  try {
    await a.send(Buffer.from("one"), bPort, HOST);
    await a.send(Buffer.from("two"), bPort, HOST);
    // Let both datagrams arrive before reading so queued delivery is exercised.
    await new Promise((resolve) => setTimeout(resolve, 15));
    const first = await b.recv(50);
    const second = await b.recv(50);
    assert.equal(first?.data.toString(), "one");
    assert.equal(second?.data.toString(), "two");
  } finally {
    await a.close();
    await b.close();
  }
});

test("UdpSocket close resolves a pending recv with null", async () => {
  const socket = new UdpSocket();
  await socket.bind(HOST, 0);
  const pending = socket.recv(5000);
  await socket.close();
  assert.equal(await pending, null);
});

test("UdpSocket send rejects and recv resolves null after close", async () => {
  const socket = new UdpSocket();
  await socket.bind(HOST, 0);
  await socket.close();
  await assert.rejects(() => socket.send(Buffer.from("x"), 12345, HOST), /closed/);
  assert.equal(await socket.recv(10), null);
});

test("UdpSocket boundAddress reports the bound address:port", async () => {
  const socket = new UdpSocket();
  await socket.bind(HOST, 0);
  try {
    assert.equal(socket.boundAddress(), `${HOST}:${portOf(socket)}`);
  } finally {
    await socket.close();
  }
});
