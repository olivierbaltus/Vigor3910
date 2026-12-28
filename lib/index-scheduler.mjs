const MAX_WAIT_MS = 2000;
const BATCH_SIZE = 100;

// Keep one sync in flight and one accumulating batch. The journal files
// themselves retain the records until SQLite checkpoints its read position.
export function createIndexScheduler(sync, onError) {
  let count = 0;
  let timer;
  let running = false;
  let due = false;
  let retrying = false;

  function arm() {
    timer = setTimeout(flush, MAX_WAIT_MS);
    timer.unref?.();
  }

  async function flush() {
    clearTimeout(timer);
    timer = undefined;
    if (running) {
      due = true;
      return;
    }
    running = true;
    due = retrying = false;
    count = 0;
    try {
      await sync();
    } catch (error) {
      // Retry from the last checkpoint even if no more events arrive.
      clearTimeout(timer);
      due = false;
      retrying = true;
      arm();
      onError(error);
    } finally {
      running = false;
      if (due) void flush();
    }
  }

  function appended(n) {
    if (!n || due || retrying) return;
    count += n;
    if (count >= BATCH_SIZE) void flush();
    else if (!timer) arm();
  }

  return { appended, catchUp: flush };
}
