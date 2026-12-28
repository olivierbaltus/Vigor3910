import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync, renameSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';

// The receiver only appends complete records. History reads must never stall UDP.
export function createJournal(directory, limit = 32 * 1024 * 1024) {
  if (!Number.isSafeInteger(limit) || limit < 1) throw new Error('Invalid VIGOR_SEGMENT_BYTES.');
  const file = join(directory, 'events.jsonl');
  const archive = join(directory, 'archive');
  let bytes = statSync(file, { throwIfNoEntry: false })?.size ?? 0;
  let separator = false;
  if (bytes) {
    const fd = openSync(file, 'r');
    try {
      const last = Buffer.alloc(1);
      readSync(fd, last, 0, 1, bytes - 1);
      separator = last[0] !== 10;
    } finally {
      closeSync(fd);
    }
  }

  function rotate() {
    mkdirSync(archive, { recursive: true, mode: 0o700 });
    const stamp = new Date().toISOString().replace(/[-:.]/g, '');
    let path = join(archive, `events-${stamp}-000000.jsonl`);
    for (let i = 1; existsSync(path); i++) {
      path = join(archive, `events-${stamp}-${String(i).padStart(6, '0')}.jsonl`);
    }
    renameSync(file, path);
    bytes = 0;
    separator = false;
  }

  function append(additions) {
    if (!additions.length) return;
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    let batch = '';
    let size = 0;
    function flush() {
      if (!size) return;
      try {
        appendFileSync(file, batch, { mode: 0o600 });
        bytes += size;
        separator = false;
      } catch (error) {
        bytes = statSync(file, { throwIfNoEntry: false })?.size ?? 0;
        separator = bytes !== 0;
        throw error;
      }
      batch = '';
      size = 0;
    }
    for (const event of additions) {
      const record = JSON.stringify(event) + '\n';
      const length = Buffer.byteLength(record);
      if (bytes + size && bytes + size + length + Number(separator) > limit) {
        flush();
        rotate();
      }
      if (!size && separator) {
        batch = '\n';
        size = 1;
      }
      batch += record;
      size += length;
    }
    flush();
  }

  const query = createReader(directory);
  const live = createReader(directory);
  let tail;
  function recent() {
    tail ??= live('tail').finally(() => { tail = undefined; });
    return tail;
  }
  return { append, query, recent };
}

function createReader(directory) {
  let worker;
  let serial = 0;
  const pending = new Map();
  function query(method, params) {
    if (pending.size >= 24) throw new Error('Too many concurrent log reads.');
    if (!worker) {
      worker = new Worker(new URL('./journal-index.mjs', import.meta.url), { workerData: directory });
      worker.on('message', ({ id, result, error }) => {
        const request = pending.get(id);
        pending.delete(id);
        if (error) request.reject(new Error(error));
        else request.resolve(result);
      });
      worker.on('error', (e) => console.error('Event log index unavailable', e.message));
      worker.on('exit', () => {
        for (const request of pending.values()) request.reject(new Error('Read interrupted.'));
        pending.clear();
        worker = undefined;
      });
      worker.unref();
    }
    return new Promise((resolve, reject) => {
      const id = ++serial;
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, method, params });
    });
  }
  return query;
}
