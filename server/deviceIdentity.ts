import crypto from 'node:crypto';

export type DeviceProfile = 'windows_workstation' | 'kali_development' | 'iphone_mobile';
export type DevicePermission =
  | 'brain:query'
  | 'learning:read'
  | 'learning:propose'
  | 'learning:review'
  | 'learning:correct'
  | 'learning:delete';

const DEVICE_PROFILES: Record<DeviceProfile, readonly DevicePermission[]> = {
  windows_workstation: [
    'brain:query', 'learning:read', 'learning:propose', 'learning:review', 'learning:correct', 'learning:delete',
  ],
  kali_development: ['brain:query', 'learning:read', 'learning:propose'],
  iphone_mobile: ['brain:query', 'learning:read', 'learning:propose', 'learning:review', 'learning:correct'],
};

export function isDeviceProfile(value: unknown): value is DeviceProfile {
  return typeof value === 'string' && Object.hasOwn(DEVICE_PROFILES, value);
}

export function permissionsForDeviceProfile(profile: DeviceProfile): readonly DevicePermission[] {
  return DEVICE_PROFILES[profile];
}

export function deviceProfileAllows(profile: unknown, permission: DevicePermission): boolean {
  return isDeviceProfile(profile) && DEVICE_PROFILES[profile].includes(permission);
}

export function issueDeviceToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}
