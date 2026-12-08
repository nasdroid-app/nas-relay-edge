# Android 24/7 Keep-Alive & Battery Compatibility Matrix

Community-maintained guide for running a spare Android phone reliably as a 24/7 private NAS with NASDroid.

> **Battery Safety Tip**: Never leave an aging phone at 100% charge in a hot enclosed space. Prefer phones with a built-in **80% charge limit** or **bypass charging** mode, or pair with a simple smart-plug charging schedule, and always keep independent backups (3-2-1 rule) of irreplaceable files.

## Verified ROM / Brand Playbooks

| Brand / ROM | Background Stability | Key Settings Required | Charge Limit / Bypass | Notes |
|---|---|---|---|---|
| **Google Pixel (Stock Android 13–15)** | Excellent | App Info → App battery usage → **Unrestricted** | Built-in **Limit to 80%** (Android 15 QPR1+) | Minimal background killing; ideal low-wattage spare-phone NAS |
| **Samsung (One UI 5–7)** | Very Good | Battery → **Unrestricted**; add NASDroid to **Never sleeping apps** | Built-in **Battery protection → Maximum (80%)** | Very reliable once excluded from Sleeping Apps |
| **Xiaomi / Redmi / POCO (MIUI / HyperOS)** | Good (with setup) | Battery saver → **No restrictions**; enable **Autostart**; lock card in Recents | Built-in **80% battery protection** on recent models | Disable "Clear cache when device is locked" in Security app |
| **OnePlus / OPPO / Realme (OxygenOS / ColorOS)** | Good (with setup) | Battery → **Allow background activity** & **Allow auto-launch**; lock in Recents | Built-in **80% charging limit** | Turn off Sleep Standby Optimization if overnight drops occur |
| **Sony Xperia** | Excellent | Battery → **Unrestricted** | Built-in **H.S. Power Control** (direct bypass power!) | One of the best spare-phone NAS choices due to hardware bypass power |
| **LineageOS / GrapheneOS** | Excellent | Battery → **Unrestricted** | Kernel/ROM charging limit supported on many devices | Cleanest AOSP background behavior |

## Contribute Your Device Report

Running NASDroid on another phone model or ROM? Open a **[Device 24/7 Keep-Alive Report](../../issues/new?template=device_compatibility.md)** or submit a PR updating this table!
