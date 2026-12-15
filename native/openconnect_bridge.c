//go:build cgo

#include "openconnect_bridge.h"

#include <errno.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/log.h>
#define VPN_REPORTED_OS "android"
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <TargetConditionals.h>
#if TARGET_OS_IOS
#define VPN_REPORTED_OS "apple-ios"
#endif
#endif
#ifndef VPN_REPORTED_OS
#define VPN_REPORTED_OS NULL
#endif

// The pinned app build patches upstream to fail closed on HIP requirements,
// require gateway prelogin, and never replay password POSTs on transport failure.
extern int tattoo_openconnect_policy_v3(void);
extern void tattoo_openconnect_set_hip_facts(struct openconnect_info *vpn,
                                            const char *user, const char *os_release);
extern int tattoo_openconnect_hip_failed(const struct openconnect_info *vpn);

struct tattoo_vpn {
    struct openconnect_info *vpn;
    char control_ip[64];
    const char *user;
    const char *password;
    char *hip_user;
    char *hip_os_release;
    int cmd;
    int rejected;
    int forms;
    int gateway;
};

static int allowed_host(struct tattoo_vpn *s)
{
    const char *hostname = openconnect_get_dnsname(s->vpn);
    return hostname && !strcasecmp(hostname, VPN_HOST) && openconnect_get_port(s->vpn) == VPN_PORT;
}

static int resolve_vpn(void *opaque, const char *host, const char *service,
                       const struct addrinfo *hints, struct addrinfo **result)
{
    struct tattoo_vpn *s = opaque;
    if (!host || strcasecmp(host, VPN_HOST) || !service || strcmp(service, "443") || !allowed_host(s)) {
        s->rejected = 1;
        return EAI_NONAME;
    }
    // Auth is already on a time-limited Go context. Never block OpenConnect
    // (including an in-flight Stop) on a libc DNS lookup or follow another host.
    struct addrinfo numeric = *hints;
    numeric.ai_flags |= AI_NUMERICHOST;
    return getaddrinfo(s->control_ip, service, &numeric, result);
}

void tattoo_vpn_diagnose(enum tattoo_vpn_event event)
{
#ifdef __ANDROID__
    static const char *const messages[] = {
        [VPN_DNS_FAILED] = "gateway-dns-failed",
        [VPN_START_TIMEOUT] = "startup-timeout",
        [VPN_INIT_FAILED] = "client-init-failed",
        [VPN_TLS_REJECTED] = "gateway-certificate-rejected",
        [VPN_PORTAL_FORM] = "portal-password-form",
        [VPN_GATEWAY_FORM] = "gateway-password-form",
        [VPN_AUTH_REJECTED] = "gateway-auth-rejected",
        [VPN_AUTH_TRANSPORT_FAILED] = "gateway-auth-transport-failed",
        [VPN_CONFIG_FAILED] = "gateway-tunnel-config-failed",
        [VPN_MISSING_NETWORK] = "gateway-network-config-missing",
        [VPN_INVALID_TUNNEL_ADDRESS] = "gateway-tunnel-address-invalid",
        [VPN_PACKET_STACK_FAILED] = "local-packet-stack-config-failed",
        [VPN_MISSING_TUNNEL_DNS] = "gateway-dns-not-routable-through-tunnel",
        [VPN_CAMPUS_FALLBACK_DNS] = "using-published-campus-dns-through-tunnel",
        [VPN_LOCAL_SETUP_FAILED] = "local-tunnel-setup-failed",
        [VPN_PROXY_READY] = "proxy-ready",
        [VPN_PROXY_DIAL_FAILED] = "proxy-upstream-unreachable",
        [VPN_PROXY_DIAL_OK] = "proxy-upstream-connected",
        [VPN_STOPPED] = "tunnel-stopped",
    };
    if ((unsigned)event < sizeof(messages) / sizeof(messages[0]) && messages[event])
        __android_log_write(ANDROID_LOG_INFO, "TattooCampusTunnel", messages[event]);
#else
    (void)event;
#endif
}

void tattoo_vpn_diagnose_network(int mtu, int address_families, int dns_servers)
{
#ifdef __ANDROID__
    __android_log_print(ANDROID_LOG_INFO, "TattooCampusTunnel",
                        "gateway-network mtu=%d family-mask=%d dns-count=%d",
                        mtu, address_families, dns_servers);
#else
    (void)mtu;
    (void)address_families;
    (void)dns_servers;
#endif
}

static void report_setup_progress(void *opaque, int level, const char *format, ...)
{
    (void)opaque;
    (void)level;
#ifdef __ANDROID__
    // Only forward fixed messages added to the pinned client, never its
    // generic progress text, which can contain URLs and server responses.
    if (!strcmp(format, "Tattoo: gateway requires HIP\n")) {
        __android_log_write(ANDROID_LOG_INFO, "TattooCampusTunnel", "gateway-requires-HIP");
    } else if (!strcmp(format, "Tattoo: getconfig result %d\n") ||
               !strcmp(format, "Tattoo: HIP check result %d\n") ||
               !strcmp(format, "Tattoo: HTTPS tunnel result %d\n") ||
               !strcmp(format, "Tattoo: HTTPS tunnel HTTP status %d\n")) {
        va_list args;
        va_start(args, format);
        __android_log_print(ANDROID_LOG_INFO, "TattooCampusTunnel", format, va_arg(args, int));
        va_end(args);
    }
#else
    (void)format;
#endif
}

#ifdef SO_NOSIGPIPE
static void protect_app_from_sigpipe(void *opaque, int fd)
{
    (void)opaque;
    int enabled = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
}
#endif

#ifdef __APPLE__
static int append_certificate(CFMutableArrayRef certs, const unsigned char *der, int size)
{
    if (!der || size <= 0)
        return 0;
    CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, der, size, kCFAllocatorNull);
    if (!data)
        return 0;
    SecCertificateRef cert = SecCertificateCreateWithData(kCFAllocatorDefault, data);
    CFRelease(data);
    if (!cert)
        return 0;
    CFArrayAppendValue(certs, cert);
    CFRelease(cert);
    return 1;
}
#endif

static int verify_peer(void *opaque, const char *reason)
{
    (void)reason;
#if defined(__ANDROID__) || defined(__APPLE__)
    struct tattoo_vpn *s = opaque;
    if (!allowed_host(s))
        return -EPERM;
#endif

#if defined(__ANDROID__)
    int result = tattoo_android_verify_peer(s->vpn);
    if (result)
        tattoo_vpn_diagnose(VPN_TLS_REJECTED);
    return result;
#elif defined(__APPLE__)
    // The app's OpenSSL has no anchor bundle. Verify the actual TLS leaf and
    // chain, for the sole allowed host, against Apple's system trust instead.
    // Disallow network fetching so validation can't escape the app's timeout.
    int result = -EPERM;
    unsigned char *leaf = NULL;
    struct oc_cert *chain = NULL;
    SecPolicyRef policy = NULL;
    SecTrustRef trust = NULL;
    CFMutableArrayRef certs = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
    if (!certs)
        return result;
    int size = openconnect_get_peer_cert_DER(s->vpn, &leaf);
    if (!append_certificate(certs, leaf, size))
        goto out;
    int count = openconnect_get_peer_cert_chain(s->vpn, &chain);
    for (int i = 0; i < count; i++) {
        if (size == chain[i].der_len && !memcmp(leaf, chain[i].der_data, size))
            continue;
        if (!append_certificate(certs, chain[i].der_data, chain[i].der_len))
            goto out;
    }
    policy = SecPolicyCreateSSL(true, CFSTR(VPN_HOST));
    if (policy && SecTrustCreateWithCertificates(certs, policy, &trust) == errSecSuccess &&
        SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess && SecTrustEvaluateWithError(trust, NULL))
        result = 0;
out:
    if (trust)
        CFRelease(trust);
    if (policy)
        CFRelease(policy);
    CFRelease(certs);
    if (chain)
        openconnect_free_peer_cert_chain(s->vpn, chain);
    free(leaf);
    return result;
#else
    // Other builds only accept certificates through OpenConnect's verifier.
    (void)opaque;
    return -EPERM;
#endif
}

static int named(const char *s, const char *value)
{
    return s && !strcmp(s, value);
}

static int process_form(void *opaque, struct oc_auth_form *form)
{
    struct tattoo_vpn *s = opaque;
    if (!allowed_host(s) || !form || !s->user || !s->password || form->action || form->error)
        goto reject;

    if (named(form->auth_id, "_portal") && s->forms == 1 && !s->gateway) {
        struct oc_form_opt_select *gateways = form->authgroup_opt;
        if (!gateways || form->opts != &gateways->form || gateways->form.next ||
            gateways->form.type != OC_FORM_OPT_SELECT || !named(gateways->form.name, "gateway"))
            goto reject;
        for (int i = 0; i < gateways->nr_choices; i++) {
            const char *name = gateways->choices[i]->name;
            if (name && (!strcasecmp(name, VPN_HOST) || !strcasecmp(name, VPN_HOST ":443"))) {
                if (openconnect_set_option_value(&gateways->form, name))
                    return OC_FORM_RESULT_ERR;
                s->gateway = 1;
                return OC_FORM_RESULT_NEWGROUP;
            }
        }
    } else if (named(form->auth_id, "_login") && s->forms == s->gateway && !form->authgroup_opt) {
        struct oc_form_opt *user = form->opts;
        struct oc_form_opt *pass = user ? user->next : NULL;
        if (!user || !named(user->name, "user") || user->flags || !pass ||
            pass->next || !named(pass->name, "passwd") || pass->flags ||
            pass->type != OC_FORM_OPT_PASSWORD || !named(pass->label, "Password: ") || pass->_value)
            goto reject;
        if (user->type == OC_FORM_OPT_TEXT && !user->_value) {
            if (openconnect_set_option_value(user, s->user))
                return OC_FORM_RESULT_ERR;
        } else if (user->type != OC_FORM_OPT_HIDDEN || !s->gateway || !named(user->_value, s->user)) {
            goto reject;
        }
        s->forms++;
        tattoo_vpn_diagnose(s->gateway ? VPN_GATEWAY_FORM : VPN_PORTAL_FORM);
        if (openconnect_set_option_value(pass, s->password))
            return OC_FORM_RESULT_ERR;
        return OC_FORM_RESULT_OK;
    }
reject:
    s->rejected = 1;
    return OC_FORM_RESULT_CANCELLED;
}

void tattoo_vpn_interrupt(struct tattoo_vpn *s)
{
    // Detach wakes all OpenConnect select() calls without starting an HTTPS
    // logout transaction while the app may be offline or shutting down.
    char command = OC_CMD_DETACH;
    while (write(s->cmd, &command, 1) < 0 && errno == EINTR) {}
}

static void abort_reconnected(void *opaque)
{
    // The pushed address, MTU, and DNS belong to the initial tunnel; don't
    // continue proxying on a reconfigured connection with stale settings.
    tattoo_vpn_interrupt(opaque);
}

int tattoo_vpn_init(void)
{
    return tattoo_openconnect_policy_v3() == 3 ? openconnect_init_ssl() : -1;
}

struct tattoo_vpn *tattoo_vpn_new(const char *control_ip)
{
    struct tattoo_vpn *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->vpn = openconnect_vpninfo_new("Tattoo", verify_peer, NULL, process_form, report_setup_progress, s);
    if (!s->vpn)
        goto fail;
    s->cmd = openconnect_setup_cmd_pipe(s->vpn);
    if (s->cmd < 0 || s->cmd >= FD_SETSIZE ||
        openconnect_set_protocol(s->vpn, "gp") ||
        openconnect_parse_url(s->vpn, "https://" VPN_HOST "/global-protect") ||
        openconnect_set_reported_os(s->vpn, VPN_REPORTED_OS) ||
        openconnect_set_localname(s->vpn, "Tattoo") ||
        openconnect_set_http_auth(s->vpn, NULL) || openconnect_disable_dtls(s->vpn))
        goto fail;
    if (strlen(control_ip) >= sizeof(s->control_ip))
        goto fail;
    strcpy(s->control_ip, control_ip);
    openconnect_override_getaddrinfo(s->vpn, resolve_vpn);
    openconnect_set_reconnected_handler(s->vpn, abort_reconnected);
    openconnect_set_external_browser_callback(s->vpn, NULL);
#ifdef SO_NOSIGPIPE
    openconnect_set_protect_socket_handler(s->vpn, protect_app_from_sigpipe);
#endif
#if defined(__ANDROID__) || defined(__APPLE__)
    // Leave OpenConnect's trust store empty so the platform verifier decides.
    openconnect_set_system_trust(s->vpn, 0);
#endif
    return s;
fail:
    tattoo_vpn_free(s);
    return NULL;
}

int tattoo_vpn_connect(struct tattoo_vpn *s, const char *user, const char *password,
                       const char *os_release)
{
    if (os_release && *os_release) {
        s->hip_user = strdup(user);
        s->hip_os_release = strdup(os_release);
        if (!s->hip_user || !s->hip_os_release)
            return -1;
        tattoo_openconnect_set_hip_facts(s->vpn, s->hip_user, s->hip_os_release);
    }
    s->user = user;
    s->password = password;
    int ret = openconnect_obtain_cookie(s->vpn);
    s->user = s->password = NULL;
    if (!allowed_host(s) || s->rejected || ret == -EPERM || ret == -EACCES || ret == -EINVAL) {
        tattoo_vpn_diagnose(VPN_AUTH_REJECTED);
        return -2;
    }
    if (ret) {
        tattoo_vpn_diagnose(VPN_AUTH_TRANSPORT_FAILED);
        return -1;
    }
    if (s->forms != 2 || !openconnect_get_cookie(s->vpn)) {
        tattoo_vpn_diagnose(VPN_AUTH_REJECTED);
        return -2;
    }
    ret = openconnect_make_cstp_connection(s->vpn);
    if (ret)
        tattoo_vpn_diagnose(VPN_CONFIG_FAILED);
    if (!allowed_host(s) || s->rejected)
        return -2;
    if (ret && tattoo_openconnect_hip_failed(s->vpn))
        return -4;
    if (ret == -EPERM || ret == -EACCES)
        return -2;
    return ret ? -1 : 0;
}

const struct oc_ip_info *tattoo_vpn_ip_info(struct tattoo_vpn *s)
{
    const struct oc_ip_info *info = NULL;
    openconnect_get_ip_info(s->vpn, &info, NULL, NULL);
    return info;
}

int tattoo_vpn_attach(struct tattoo_vpn *s, int fd)
{
    return fd < FD_SETSIZE ? openconnect_setup_tun_fd(s->vpn, fd) : -EINVAL;
}

void tattoo_vpn_run(struct tattoo_vpn *s)
{
    openconnect_mainloop(s->vpn, 0, 1);
}

void tattoo_vpn_free(struct tattoo_vpn *s)
{
    if (s->vpn)
        openconnect_vpninfo_free(s->vpn);
    free(s->hip_user);
    free(s->hip_os_release);
    free(s);
}
