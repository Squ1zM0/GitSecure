// Phase 26: the visitor's optional GitHub token for device scans.
//
// Strict handling rules (Freddy's ruling, Dec 13, 2026):
// - Memory only. The token lives in this module-level variable for
//   the life of the tab and nowhere else: never localStorage,
//   sessionStorage, or cookies, and closing the tab clears it.
// - It is used only as the Authorization header on api.github.com
//   calls made from the visitor's browser (see device-scan.ts,
//   githubHeaders - the one place the header is built).
// - It is never sent to GitSecure's server: no API route, header,
//   log, or analytics event ever carries it. The history endpoint
//   request is built without it, and a test statically checks that
//   the token identifier appears only in this module, device-scan.ts,
//   and the UI component that collects it.
// - Optional enhancer only. A device scan works without it inside
//   the unauthenticated GitHub quota; the token only raises that
//   quota for bigger repos.

let deviceToken: string | null = null;

export function setDeviceToken(token: string): void {
  const trimmed = token.trim();
  deviceToken = trimmed.length > 0 ? trimmed : null;
}

export function getDeviceToken(): string | null {
  return deviceToken;
}

export function hasDeviceToken(): boolean {
  return deviceToken !== null;
}

/** Forget the token immediately. The UI remove control calls this. */
export function clearDeviceToken(): void {
  deviceToken = null;
}
