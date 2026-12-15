#ifndef TATTOO_OPENCONNECT_BRIDGE_H
#define TATTOO_OPENCONNECT_BRIDGE_H

#include <openconnect.h>

#define VPN_HOST "vpn.ntut.edu.tw"
#define VPN_PORT 443

/* Fixed diagnostic events. No credentials, server text, or network addresses. */
enum tattoo_vpn_event {
    VPN_DNS_FAILED,
    VPN_START_TIMEOUT,
    VPN_INIT_FAILED,
    VPN_TLS_REJECTED,
    VPN_PORTAL_FORM,
    VPN_GATEWAY_FORM,
    VPN_AUTH_REJECTED,
    VPN_AUTH_TRANSPORT_FAILED,
    VPN_CONFIG_FAILED,
    VPN_MISSING_NETWORK,
    VPN_INVALID_TUNNEL_ADDRESS,
    VPN_PACKET_STACK_FAILED,
    VPN_MISSING_TUNNEL_DNS,
    VPN_CAMPUS_FALLBACK_DNS,
    VPN_LOCAL_SETUP_FAILED,
    VPN_PROXY_READY,
    VPN_PROXY_DIAL_FAILED,
    VPN_PROXY_DIAL_OK,
    VPN_STOPPED
};
void tattoo_vpn_diagnose(enum tattoo_vpn_event event);
void tattoo_vpn_diagnose_network(int mtu, int address_families, int dns_servers);

struct tattoo_vpn;
int tattoo_vpn_init(void);
struct tattoo_vpn *tattoo_vpn_new(const char *control_ip);
int tattoo_vpn_connect(struct tattoo_vpn *s, const char *user, const char *password,
                       const char *os_release);
const struct oc_ip_info *tattoo_vpn_ip_info(struct tattoo_vpn *s);
int tattoo_vpn_attach(struct tattoo_vpn *s, int fd);
void tattoo_vpn_interrupt(struct tattoo_vpn *s);
void tattoo_vpn_run(struct tattoo_vpn *s);
void tattoo_vpn_free(struct tattoo_vpn *s);

#ifdef __ANDROID__
int tattoo_android_verify_peer(struct openconnect_info *vpn);
#endif

#endif
