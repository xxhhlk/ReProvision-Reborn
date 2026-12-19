# Changelog

## v0.8.15 - 2026-12-19

- **The daemon sleeps until a renewal is actually due.** The app publishes the earliest expiry of your signed apps, and the daemon waits until the first check of that cycle (capped at 48 hours) instead of waking the app every two hours. The signing timer is now a wall-clock dispatch timer, so a fire date missed while the device was asleep is handled correctly on wake.
- **Background re-signing waits for a network.** The daemon no longer launches the app just to fail while offline: it waits for connectivity, signing itself waits up to 20 seconds for the network to come back after a wake, and repeated network failures back off (5/15/30/60 minutes). You are only notified after three consecutive network failures.
- **The daemon keeps its own log.** `/var/mobile/Documents/ReProvision-Daemon.log` records timer scheduling, sleep durations, network state and signing outcomes, which were previously invisible because this device has no syslogd.
- **Fixed the "force re-sign" switch being ignored.** The preference reader looked up `shouldForceResign` while the settings switch writes `forceResign`, so the switch never changed the behavior.
- The sign-in log keeps one previous file (`.old`) when it rolls over instead of deleting it.

## v0.8.14 - 2026-12-19

- **Default anisette server moved to `ani3.stikstore.app`.** The jkcoxson hosts stopped answering the v3 endpoints in December 2026, which made sign-in fail with -22410 again. Stikstore is listed first in the server picker.
- **No silent fallback to the device's AuthKit anisette.** When the anisette server cannot be reached, sign-in stops with a clear "Anisette server unavailable" message instead of sending Apple a broken attestation and reporting -22410.
- **A portal 1100 no longer clears the credentials while the anisette server is down.** If a developer portal request went out without anisette headers, the 1100 says nothing about the token, so the saved credentials are kept.

## v0.8.13 - 2026-11-26

- **Fixed an app that signed fine but never showed up under its developer** in Settings → General → Profiles & Device Management. An App ID is matched by name as well as by identifier, and its identifier cannot be changed once the entry exists, so an entry that had drifted (the team suffix applied twice) kept handing out a profile for an app id nobody has. Such an entry is now deleted and recreated with the identifier the binary is actually signed with.
- **A stale profile no longer eats one of your three slots.** A free Apple ID allows three provisioning profiles per team on a device, and a re-sign takes a new one. A profile whose app id does not match its app is orphaned: uninstalling the app does not remove it, and it counts against the limit anyway. If signing stops with "there already are 3 signed apps", check `/var/MobileDevice/ProvisioningProfiles/` and remove the orphan.

## v0.8.12 - 2026-11-26

Apple ID sign-in rewrite. Signing itself was fine; the parts that touch Apple's authentication servers were not, and this release replaces them.

- **2FA inside the app.** The verification code is entered in ReProvision instead of being collected in Settings and passed back through a URL. The field is marked as a one-time code so the keyboard offers the code from Messages.
- **SMS or voice, to the number you choose.** Trusted phone numbers are listed as Apple returns them, and the delivery mode is picked per number.
- **Remote Mac anisette on every iOS version.** It was previously limited to iOS 17 and newer, which left older jailbreaks on the device's own AKD. AKD cannot reach its ADI keys there, so every request carried the same `X-Apple-I-MD-M` and Apple rejected the sign-in with -22410 / -80046.
- **A device identity that survives a relaunch.** The anisette server provisions an `adi_pb` once and the device keeps it, so the identity Apple sees stays fixed while the one-shot attestation stays fresh. Cold starts no longer invalidate the saved token (portal resultCode 1100) and no longer ask for the password and a 2FA code again.
- **Fixed the 2FA exchange.** `/auth`, `verify/phone` and `verify/phone/securitycode` now use JSON content negotiation, all three share one session so cookies tie them together, and a code is only reported as wrong when Apple returns -21669 rather than on any HTTP 400.
- **Fixed "session expired" after 2FA.** Developer Services requests present the same anisette identity that minted the GS token; the mismatch was what made the portal answer 1100 and drop the session.
- **Sign-in diagnostics in a file.** `/var/mobile/Documents/ReProvision-2FA.log` records the GSA steps, attestation fingerprints and portal result codes. iOS 13 has no syslogd and no `log` tool, so there was nowhere to look before.
- **The anisette server is a picker.** Four v3 servers are listed under Settings → Advanced instead of a free-text URL. They all speak the same protocol and the identity lives on the device, so switching one only costs a fresh sign-in.
- Removed tracked pre-edit backups from the repository and ignored the pattern.

Verified end to end on iOS 13.4.1: sign in once with 2FA, force-quit, relaunch, and re-sign without signing in again.

## v0.8.4 - 2026-06-05

Repository maintenance release. No application binary is attached to this release.

- Documented the current conservative maintenance scope.
- Added security reporting guidance for sensitive workflows.
- Added structured issue templates for reproducible bug reports and non-sensitive security hardening suggestions.
- Added a best-effort DevSkim security scanning baseline.
