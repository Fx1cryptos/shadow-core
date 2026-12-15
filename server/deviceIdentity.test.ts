import assert from 'node:assert/strict';
import test from 'node:test';
import {
  deviceProfileAllows,
  issueDeviceToken,
  permissionsForDeviceProfile,
} from './deviceIdentity.ts';

test('device profiles have distinct least-privilege access and no administrative permissions', () => {
  const windows = permissionsForDeviceProfile('windows_workstation');
  const kali = permissionsForDeviceProfile('kali_development');
  const iphone = permissionsForDeviceProfile('iphone_mobile');
  assert.ok(windows.includes('learning:delete'));
  assert.ok(!kali.includes('learning:review') && !kali.includes('learning:delete'));
  assert.ok(iphone.includes('learning:review') && !iphone.includes('learning:delete'));
  for (const profile of [windows, kali, iphone]) {
    assert.ok(!profile.some((permission) => permission.startsWith('admin:')));
  }
  assert.equal(deviceProfileAllows('legacy', 'brain:query'), false);
});

test('issued device credentials contain 256 bits of random material and have token-safe encoding', () => {
  const token = issueDeviceToken();
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(token, issueDeviceToken());
});
