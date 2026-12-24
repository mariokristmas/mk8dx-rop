/** Promise-based IPv4 UDP socket wrapper with queued receive and timeouts. */

import * as dgram from "node:dgram";

export interface ReceivedDatagram {
  data: Buffer;
  rinfo: dgram.RemoteInfo;
}

interface Waiter {
  resolve: (value: ReceivedDatagram | null) => void;
  timer: NodeJS.Timeout;
}

export class UdpSocket {
  readonly socket: dgram.Socket;
  queue: ReceivedDatagram[] = [];
  waiters: Waiter[] = [];
  closed = false;
  lastError: Error | null = null;

  constructor() {
    this.socket = dgram.createSocket({ type: "udp4", reuseAddr: false });
    this.socket.on("message", (msg, rinfo) => {
      const item: ReceivedDatagram = { data: Buffer.from(msg), rinfo };
      const waiter = this.waiters.shift();
      if (waiter) {
        clearTimeout(waiter.timer);
        waiter.resolve(item);
      } else {
        this.queue.push(item);
      }
    });
    this.socket.on("error", (err) => {
      this.lastError = err;
      while (this.waiters.length > 0) {
        const waiter = this.waiters.shift();
        if (waiter) {
          clearTimeout(waiter.timer);
          waiter.resolve(null);
        }
      }
    });
  }

  bind(address: string, port: number): Promise<void> {
    return new Promise((resolve, reject) => {
      const onError = (err: Error): void => {
        this.socket.off("listening", onListening);
        reject(err);
      };
      const onListening = (): void => {
        this.socket.off("error", onError);
        resolve();
      };
      this.socket.once("error", onError);
      this.socket.once("listening", onListening);
      try {
        this.socket.bind({ address, port, exclusive: true });
      } catch (err) {
        this.socket.off("error", onError);
        this.socket.off("listening", onListening);
        reject(err as Error);
      }
    });
  }

  boundAddress(): string {
    try {
      const addr = this.socket.address();
      return `${addr.address}:${addr.port}`;
    } catch {
      return "unbound";
    }
  }

  send(data: Buffer, port: number, host: string): Promise<number> {
    return new Promise((resolve, reject) => {
      if (this.closed) {
        reject(new Error("UDP socket is closed"));
        return;
      }
      this.socket.send(data, port, host, (err, bytes) => {
        if (err) {
          reject(err);
        } else {
          resolve(bytes);
        }
      });
    });
  }

  recv(timeoutMs: number): Promise<ReceivedDatagram | null> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift() as ReceivedDatagram);
    }
    if (this.closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      const waiter: Waiter = {
        resolve,
        timer: setTimeout(
          () => {
            const index = this.waiters.indexOf(waiter);
            if (index >= 0) {
              this.waiters.splice(index, 1);
            }
            resolve(null);
          },
          Math.max(0, timeoutMs)
        )
      };
      this.waiters.push(waiter);
    });
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    for (const waiter of this.waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.resolve(null);
    }
    await new Promise<void>((resolve) => {
      try {
        this.socket.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }
}
