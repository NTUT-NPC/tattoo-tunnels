//go:build android && cgo

#if defined(__ANDROID__)

#include "openconnect_bridge.h"
#include "openconnect_peer_name.h"

#include <errno.h>
#include <jni.h>
#include <string.h>

static JavaVM *java_vm;
static jclass trust_class;
static jmethodID verify_peer_chain;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;

    // JNI_OnLoad has the app class loader; OpenConnect may call back from a Go thread.
    jclass local = (*env)->FindClass(env, "dev/tattoo/tunnels/CampusTunnelTrust");
    if (!local)
        return JNI_ERR;
    jmethodID verifier = (*env)->GetStaticMethodID(env, local, "verifyPeerChain",
                                                  "([[BLjava/lang/String;)V");
    if (!verifier)
        return JNI_ERR;
    jclass global = (*env)->NewGlobalRef(env, local);
    if (!global)
        return JNI_ERR;
    trust_class = global;
    verify_peer_chain = verifier;
    java_vm = vm;
    return JNI_VERSION_1_6;
}

static int is_leaf(const struct oc_cert *cert, const unsigned char *leaf, int size)
{
    return cert->der_len == size && !memcmp(cert->der_data, leaf, size);
}

static int put_der(JNIEnv *env, jobjectArray certs, int index, const unsigned char *der, int size)
{
    if (!der || size <= 0)
        return 0;
    jbyteArray bytes = (*env)->NewByteArray(env, size);
    if (!bytes)
        return 0;
    (*env)->SetByteArrayRegion(env, bytes, 0, size, (const jbyte *)der);
    if (!(*env)->ExceptionCheck(env))
        (*env)->SetObjectArrayElement(env, certs, index, bytes);
    (*env)->DeleteLocalRef(env, bytes);
    return !(*env)->ExceptionCheck(env);
}

static int verify_chain(JNIEnv *env, const unsigned char *leaf, int size,
                        const struct oc_cert *chain, int count)
{
    int result = -EPERM;
    if ((*env)->PushLocalFrame(env, 4) != JNI_OK) {
        (*env)->ExceptionClear(env);
        return result;
    }

    int entries = 1;
    for (int i = 0; i < count; i++) {
        if (!is_leaf(&chain[i], leaf, size))
            entries++;
    }
    jclass bytes_class = (*env)->FindClass(env, "[B");
    if (!bytes_class)
        goto out;
    jobjectArray certs = (*env)->NewObjectArray(env, entries, bytes_class, NULL);
    if (!certs || !put_der(env, certs, 0, leaf, size))
        goto out;
    int index = 1;
    for (int i = 0; i < count; i++) {
        if (!is_leaf(&chain[i], leaf, size) &&
            !put_der(env, certs, index++, chain[i].der_data, chain[i].der_len))
            goto out;
    }
    jstring host = (*env)->NewStringUTF(env, VPN_HOST);
    if (!host)
        goto out;
    (*env)->CallStaticVoidMethod(env, trust_class, verify_peer_chain, certs, host);
    if (!(*env)->ExceptionCheck(env))
        result = 0;
out:
    // Do not expose platform validation errors or leave them pending on a Go thread.
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);
    (*env)->PopLocalFrame(env, NULL);
    return result;
}

int tattoo_android_verify_peer(struct openconnect_info *vpn)
{
    if (!java_vm)
        return -EPERM;
    int result = -EPERM;
    unsigned char *leaf = NULL;
    struct oc_cert *chain = NULL;
    int size = openconnect_get_peer_cert_DER(vpn, &leaf);
    if (!leaf || size <= 0)
        goto out;

    const unsigned char *next = leaf;
    X509 *cert = d2i_X509(NULL, &next, size);
    int matched = cert && next == leaf + size && tattoo_peer_name_matches(cert, VPN_HOST);
    X509_free(cert);
    if (!matched)
        goto out;
    int count = openconnect_get_peer_cert_chain(vpn, &chain);
    if (count < 0)
        goto out;

    JNIEnv *env;
    jint state = (*java_vm)->GetEnv(java_vm, (void **)&env, JNI_VERSION_1_6);
    if (state == JNI_EDETACHED) {
        if ((*java_vm)->AttachCurrentThread(java_vm, &env, NULL) != JNI_OK)
            goto out;
    } else if (state != JNI_OK) {
        goto out;
    }
    result = verify_chain(env, leaf, size, chain, count);
    if (state == JNI_EDETACHED)
        (*java_vm)->DetachCurrentThread(java_vm);
out:
    if (chain)
        openconnect_free_peer_cert_chain(vpn, chain);
    openconnect_free_cert_info(vpn, leaf);
    return result;
}

#endif
