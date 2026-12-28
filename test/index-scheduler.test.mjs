import assert from 'node:assert/strict';
import test from 'node:test';
import { createIndexScheduler } from '../lib/index-scheduler.mjs';

test('the first event starts the deadline, 100 events cancel it, and idle time does no work', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let runs = 0;
  const { appended } = createIndexScheduler(() => { runs++; }, assert.fail);
  const tick = ms => t.mock.timers.tick(ms);
  appended(0);
  tick(10000);
  assert.equal(runs, 0);
  appended(1);
  tick(1999);
  appended(98);
  assert.equal(runs, 0);
  tick(1);
  assert.equal(runs, 1);
  await Promise.resolve();
  appended(99);
  tick(100);
  appended(1);
  assert.equal(runs, 2);
  await Promise.resolve();
  tick(10000);
  assert.equal(runs, 2);
});

test('a blocked worker gets one follow-up when either threshold expires', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const calls = [];
  const { appended, catchUp } = createIndexScheduler(() => {
    const job = Promise.withResolvers();
    calls.push(job);
    return job.promise;
  }, assert.fail);
  const startup = catchUp();
  appended(1);
  t.mock.timers.tick(2000);
  appended(9);
  assert.equal(calls.length, 1);
  calls[0].resolve();
  await startup;
  assert.equal(calls.length, 2);
  appended(100);
  appended(400);
  assert.equal(calls.length, 2);
  calls[1].resolve();
  await Promise.resolve();
  assert.equal(calls.length, 3);
  calls[2].resolve();
  await Promise.resolve();
  t.mock.timers.tick(5000);
  assert.equal(calls.length, 3);
});

test('a failed batch is retried once the delay expires even if the input stops', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let runs = 0;
  const errors = [];
  const { appended } = createIndexScheduler(async () => {
    if (++runs === 1) throw new Error('test');
  }, error => errors.push(error.message));
  appended(100);
  await Promise.resolve();
  assert.deepEqual(errors, ['test']);
  appended(200);
  t.mock.timers.tick(1999);
  assert.equal(runs, 1);
  t.mock.timers.tick(1);
  assert.equal(runs, 2);
});
