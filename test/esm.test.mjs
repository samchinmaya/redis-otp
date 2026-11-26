import { test } from 'node:test';
import assert from 'node:assert/strict';
import createDefault, { createOtpService } from '../dist/index.mjs';

test('ESM build exports named and default', () => {
  assert.equal(typeof createOtpService, 'function');
  assert.equal(createDefault, createOtpService);
});
