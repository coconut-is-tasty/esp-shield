/* secrets.example.h - copy to secrets.h and edit. Never commit secrets.h. */
#ifndef ESPHOLE_SECRETS_H
#define ESPHOLE_SECRETS_H

#define ESPHOLE_WIFI_SSID "your-2g4-ssid"
#define ESPHOLE_WIFI_PASS "your-password"

/* Static IP OUTSIDE your DHCP pool. Match your LAN subnet. */
#define ESPHOLE_STATIC_IP "192.168.1.53"
#define ESPHOLE_GATEWAY "192.168.1.1"
#define ESPHOLE_NETMASK "255.255.255.0"

/* Shared secret required in the X-Blocklist-Token header for POST /upload.
 * CHANGE THIS before flashing. Keep it out of version control (secrets.h is
 * git-ignored). */
#define ESPHOLE_UPLOAD_TOKEN "change-me-please"

#endif
