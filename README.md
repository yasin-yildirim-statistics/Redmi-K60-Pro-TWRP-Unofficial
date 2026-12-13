# Redmi K60 Pro (`socrates`) — TWRP (Unofficial)

Unofficial **TWRP v9.0** port for **Redmi K60 Pro (`socrates`, SM8550)** with KeyMint V2 `/data` pattern/PIN decryption support.

> [!WARNING]
> **Unofficial Build & Disclaimer**
> - This is an **unofficial** community port and is not affiliated with or endorsed by the official TWRP team.
> - **Tested Environment:** Built and tested exclusively on **LineageOS 24.0 (Android 17, Kernel `5.15.223`)**. It has **not been tested on other custom ROMs or stock HyperOS/MIUI** — compatibility on other ROMs is not guaranteed.
> - **Use at Your Own Risk:** You are solely responsible for any **data loss, bootloops, bricked devices, or other issues** that may occur from flashing or using these files. Always back up your important data before proceeding.

## Downloads
Download the standalone `.img` (Fastboot) or recovery-flashable `.zip` from **[Releases](../../releases)**.

## Installation

### Fastboot
```bash
fastboot flash recovery_a TWRP_v9.0_socrates_LOS24.img
fastboot reboot bootloader
fastboot flash recovery_b TWRP_v9.0_socrates_LOS24.img
fastboot reboot recovery
```

### From Existing Recovery
Flash `TWRP_v9.0_socrates_LOS24_flashable.zip` directly in recovery (flashes both `recovery_a` and `recovery_b`).

## Technical Notes
- Boot Header v4, ramdisk-only (`100 MB`), LZ4-Legacy CPIO, `AVB0` footer (`release_string` at offset 128).
- Aligns `ro.build.version.release=17` and `ro.build.version.security_patch` for TrustZone KeyMint V2 decryption.
- Build/repack tool included in [`tools/twrp_tool.py`](tools/twrp_tool.py).
