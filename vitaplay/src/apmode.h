/*
 * Router-free AP mode: the Vita is its own Wi-Fi access point (FINDINGS.md section 8).
 */
#pragma once

/*
 * Ask the vitauap kernel plugin to raise the SoftAP under this running app, configure
 * wlan0 (192.168.5.1/24) through the SceNetPs syscalls and start the DHCP server.
 * On success fills g_config's Wi-Fi fields (SSID VitaPlay-CP, open) and g_config.ip.
 * Returns 0 on success, -1 when the plugin is absent or the AP did not come up, in
 * which case the caller should fall back to normal station mode.
 */
int apmode_start(void);
