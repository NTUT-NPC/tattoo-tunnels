#include "../hip_report.inc"

#include <assert.h>
#include <libxml/xpath.h>
#include <stdlib.h>

static void check_report(const struct hip_platform *platform, const char *release,
                         const char *expected_os, const char *ipv4, const char *ipv6)
{
    static const char user[] = "學生<&\"'>";
    static const char checksum[] = "247f30e477bcbbba6e296817fbb5fc2e";
    xmlBufferPtr report = build_hip_report(platform, user, release, "Tattoo", ipv4, ipv6,
                                           checksum, 1700000000);
    assert(report);
    xmlDocPtr doc = xmlReadMemory((const char *)xmlBufferContent(report), xmlBufferLength(report),
                                  NULL, NULL, XML_PARSE_NONET);
    assert(doc);
    xmlXPathContextPtr ctx = xmlXPathNewContext(doc);
    assert(ctx);
    const struct { const char *path; const char *expected; } fields[] = {
        {"/hip-report/@name", "hip-report"},
        {"/hip-report/md5-sum", checksum},
        {"/hip-report/user-name", user},
        {"/hip-report/host-name", "Tattoo"},
        {"/hip-report/ip-address", ipv4},
        {"/hip-report/ipv6-address", ipv6},
        {"/hip-report/generate-time", "11/14/2023 22:13:20"},
        {"/hip-report/categories/entry/@name", "host-info"},
        {"/hip-report/categories/entry/host-name", "Tattoo"},
        {"/hip-report/categories/entry/os", expected_os},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        xmlXPathObjectPtr obj = xmlXPathEvalExpression(BAD_CAST fields[i].path, ctx);
        assert(obj && obj->type == XPATH_NODESET);
        assert(xmlXPathNodeSetGetLength(obj->nodesetval) == !!fields[i].expected);
        if (fields[i].expected) {
            xmlChar *value = xmlXPathCastToString(obj);
            assert(xmlStrEqual(value, BAD_CAST fields[i].expected));
            xmlFree(value);
        }
        xmlXPathFreeObject(obj);
    }
    xmlXPathObjectPtr omitted = xmlXPathEvalExpression(BAD_CAST
        "//host-id | //client-version | //device-id | //serial-number | //domain |"
        "//mac-address | //ssid | //rooted | //managed | //compliant |"
        "//categories/entry[@name != 'host-info']", ctx);
    assert(omitted && xmlXPathNodeSetIsEmpty(omitted->nodesetval));
    xmlXPathFreeObject(omitted);
    xmlXPathFreeContext(ctx);
    xmlFreeDoc(doc);
    xmlBufferFree(report);
}

int main(void)
{
    assert(setenv("TZ", "UTC0", 1) == 0);
    tzset();
    const struct hip_platform *android = hip_platform_for("android");
    const struct hip_platform *ios = hip_platform_for("apple-ios");
    check_report(android, "17 & test", "Android 17 & test", "192.0.2.1", "2001:db8::1");
    check_report(android, "17 & test", "Android 17 & test", NULL, "2001:db8::1");
    check_report(android, "17 & test", "Android 17 & test", "192.0.2.1", NULL);
    check_report(ios, "18.7.3", "iOS 18.7.3", "192.0.2.1", "2001:db8::1");
    assert(strcmp(android->checksum_suffix, "&tattoo-android-hip-v1=1") == 0);
    assert(strcmp(ios->checksum_suffix, android->checksum_suffix) != 0);
    assert(!build_hip_report(ios, "user", NULL, "Tattoo", "192.0.2.1", NULL, "sum", 0));
    assert(!build_hip_report(android, "user", NULL, "Tattoo", "192.0.2.1", NULL, "sum", 0));
    assert(!build_hip_report(android, "user", "17", "Tattoo", NULL, NULL, "sum", 0));
    assert(!build_hip_report(android, "user", "17", "Tattoo", "not-ip", NULL, "sum", 0));
    assert(!build_hip_report(android, "bad\x01", "17", "Tattoo", "192.0.2.1", NULL, "sum", 0));

    const struct { const char *xml; int submitted, expected; } cases[] = {
        {"<response><hip-report-needed>no</hip-report-needed></response>", 0, 0},
        {"<response status='success'><hip-report-needed>yes</hip-report-needed>"
         "<delay>0</delay></response>", 0, 1},
        {"<response status='error'><hip-report-needed>no</hip-report-needed></response>", 0, -EPERM},
        {"<response><hip-report-needed>no</hip-report-needed>"
         "<hip-report-needed>yes</hip-report-needed></response>", 0, -EINVAL},
        {"<response status='success'><notification/></response>", 1, 0},
        {"<response status='error'><error>Rejected</error></response>", 1, -EPERM},
        {"<response status='success'><error>Rejected</error></response>", 1, -EINVAL},
        {"<response status='success'><anything/></response>", 1, -EINVAL},
        {"<response status='success'>", 1, -EINVAL},
        {"<response/>", 1, -EINVAL},
        {"<unrelated status='success'/>", 1, -EINVAL},
        {"<!DOCTYPE response [<!ATTLIST response status CDATA 'success'>]><response/>", 1, -EINVAL},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        assert(parse_hip_response(cases[i].xml, (int)strlen(cases[i].xml), cases[i].submitted) == cases[i].expected);
    static const char embedded_nul[] = "<response status='success'/>\0garbage";
    assert(parse_hip_response(embedded_nul, sizeof(embedded_nul) - 1, 1) == -EINVAL);
}
