# Changelog

## Unreleased

- **StadiaCast** (branch `stadiacast-ps5`): Stadia controllers now work on a PS5 console over Wi-Fi (input verified on hardware).
  HTTPS keep-alive, Date header and larger request buffers in the built-in HTTP receiver; same-device re-registration;
  SNTP/DNS sink fixes; ICE check to the SDP candidate; Assistant button honours `assistant_map` (touchpad click).
  Rumble from games is not implemented yet.

## 2.2.2 (product mirror)

Clean product source mirrored from the Ghostcontrol Toolbox 2.0 development tree.

- Native **Ghostcontrol Toolbox** homebrew title + **GhosttoothAPI** companion (no ShellUI injection).
- Controllers, Profiles, Guided Setup, Lights & Rumble, Bluetooth, Service, Diagnostics, About.
- Beta launch disclaimer with optional “Don’t show again”.
- USB + Bluetooth controller paths, profile import/export, GhostPad hooks, DualSense FX.
- README rebuilt around current console screenshots and brand assets.
- Host test suites, audit dumps, and session progress logs intentionally omitted from this repository.

## 1.0.5

Previous single-payload USB HID → virtual DualSense line (see git history before the 2.x rewrite).

- Supported controllers matrix, 8BitDo Ultimate 2C Wireless (XInput), research docs.
