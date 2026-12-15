/* Included by the pinned GlobalProtect transport and its offline test. */
#include <arpa/inet.h>
#include <errno.h>
#include <libxml/chvalid.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <string.h>
#include <time.h>

struct hip_platform {
    const char *os_prefix;
    const char *checksum_suffix;
};

static const struct hip_platform *hip_platform_for(const char *reported_os)
{
    static const struct hip_platform android = {"Android ", "&tattoo-android-hip-v1=1"};
    static const struct hip_platform ios = {"iOS ", "&tattoo-ios-hip-v1=1"};

    if (!strcmp(reported_os, "android"))
        return &android;
    if (!strcmp(reported_os, "apple-ios"))
        return &ios;
    return NULL;
}

static int hip_xml_text(const char *value)
{
    if (!value || !*value || !xmlCheckUTF8(BAD_CAST value))
        return 0;
    const unsigned char *p = BAD_CAST value;
    while (*p) {
        int len = 4;
        int ch = xmlGetUTF8Char(p, &len);
        if (ch < 0 || !xmlIsCharQ(ch))
            return 0;
        p += len;
    }
    return 1;
}

static xmlBufferPtr build_hip_report(const struct hip_platform *platform, const char *user,
                                    const char *release, const char *computer, const char *ipv4,
                                    const char *ipv6, const char *checksum, time_t now)
{
    unsigned char ip[16];
    char timestamp[32];
    struct tm local;
    if (!platform || !hip_xml_text(user) || !hip_xml_text(release) || !hip_xml_text(computer) ||
        !checksum || (!ipv4 && !ipv6) ||
        (ipv4 && inet_pton(AF_INET, ipv4, ip) != 1) ||
        (ipv6 && inet_pton(AF_INET6, ipv6, ip) != 1) ||
        now == (time_t)-1 || !localtime_r(&now, &local) ||
        !strftime(timestamp, sizeof(timestamp), "%m/%d/%Y %H:%M:%S", &local))
        return NULL;

    xmlNodePtr root = xmlNewNode(NULL, BAD_CAST "hip-report");
    xmlBufferPtr report = NULL;
    if (!root)
        return NULL;

    if (!xmlNewProp(root, BAD_CAST "name", BAD_CAST "hip-report") ||
        !xmlNewTextChild(root, NULL, BAD_CAST "md5-sum", BAD_CAST checksum) ||
        !xmlNewTextChild(root, NULL, BAD_CAST "user-name", BAD_CAST user) ||
        !xmlNewTextChild(root, NULL, BAD_CAST "host-name", BAD_CAST computer) ||
        (ipv4 && !xmlNewTextChild(root, NULL, BAD_CAST "ip-address", BAD_CAST ipv4)) ||
        (ipv6 && !xmlNewTextChild(root, NULL, BAD_CAST "ipv6-address", BAD_CAST ipv6)) ||
        !xmlNewTextChild(root, NULL, BAD_CAST "generate-time", BAD_CAST timestamp))
        goto out;

    xmlNodePtr categories = xmlNewChild(root, NULL, BAD_CAST "categories", NULL);
    xmlNodePtr host = categories ? xmlNewChild(categories, NULL, BAD_CAST "entry", NULL) : NULL;
    if (!host || !xmlNewProp(host, BAD_CAST "name", BAD_CAST "host-info") ||
        !xmlNewTextChild(host, NULL, BAD_CAST "host-name", BAD_CAST computer))
        goto out;

    xmlNodePtr os = xmlNewTextChild(host, NULL, BAD_CAST "os", BAD_CAST platform->os_prefix);
    xmlNodePtr version = os ? xmlNewText(BAD_CAST release) : NULL;
    if (!version)
        goto out;
    if (!xmlAddChild(os, version)) {
        xmlFreeNode(version);
        goto out;
    }

    report = xmlBufferCreate();
    if (report && xmlNodeDump(report, NULL, root, 0, 0) < 0) {
        xmlBufferFree(report);
        report = NULL;
    }
out:
    xmlFreeNode(root);
    return report;
}

/* A positive return means the gateway explicitly requested submission. A
 * transport error, including -EAGAIN, must not trigger a report. */
static int parse_hip_response(const char *body, int len, int submitted)
{
    if (!body || len <= 0 || memchr(body, '\0', (size_t)len))
        return -EINVAL;
    xmlDocPtr doc = xmlReadMemory(body, len, NULL, NULL,
                                 XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    xmlNodePtr root = xmlDocGetRootElement(doc);
    int result = -EINVAL;
    if (!root || doc->intSubset || doc->extSubset || root->ns ||
        !xmlStrEqual(root->name, BAD_CAST "response"))
        goto out;
    xmlChar *status = xmlGetNoNsProp(root, BAD_CAST "status");
    if (status) {
        int success = xmlStrEqual(status, BAD_CAST "success");
        xmlFree(status);
        if (!success) {
            result = -EPERM;
            goto out;
        }
    } else if (submitted) {
        goto out;
    }

    xmlNodePtr needed = NULL;
    int saw_notification = 0;
    for (xmlNodePtr node = root->children; node; node = node->next) {
        if (xmlIsBlankNode(node) || node->type == XML_COMMENT_NODE)
            continue;
        if (node->type != XML_ELEMENT_NODE || node->ns)
            goto out;
        if (submitted) {
            if (saw_notification || !xmlStrEqual(node->name, BAD_CAST "notification"))
                goto out;
            for (xmlNodePtr child = node->children; child; child = child->next)
                if (child->type != XML_TEXT_NODE && child->type != XML_CDATA_SECTION_NODE)
                    goto out;
            saw_notification = 1;
        } else if (xmlStrEqual(node->name, BAD_CAST "hip-report-needed")) {
            if (needed)
                goto out;
            needed = node;
        } else if (xmlStrEqual(node->name, BAD_CAST "error") ||
                   xmlStrEqual(node->name, BAD_CAST "status")) {
            goto out;
        }
    }
    if (submitted) {
        result = 0;
    } else if (needed && needed->children && !needed->children->next &&
               needed->children->type == XML_TEXT_NODE) {
        const xmlChar *value = needed->children->content;
        if (xmlStrEqual(value, BAD_CAST "yes"))
            result = 1;
        else if (xmlStrEqual(value, BAD_CAST "no"))
            result = 0;
    }
out:
    xmlFreeDoc(doc);
    return result;
}
