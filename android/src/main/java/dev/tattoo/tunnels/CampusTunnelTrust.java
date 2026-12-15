package dev.tattoo.tunnels;

import android.net.http.X509TrustManagerExtensions;
import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.NoSuchElementException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

final class CampusTunnelTrust {
    private static X509TrustManagerExtensions platformTrust;

    private CampusTunnelTrust() {}

    private static synchronized X509TrustManagerExtensions platformTrust()
            throws GeneralSecurityException {
        if (platformTrust == null) {
            TrustManagerFactory factory =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);

            X509TrustManager x509 = null;
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509TrustManager candidate) {
                    if (x509 != null) {
                        throw new IllegalArgumentException("Multiple platform X.509 trust managers");
                    }
                    x509 = candidate;
                }
            }
            if (x509 == null) {
                throw new NoSuchElementException("No platform X.509 trust manager");
            }
            platformTrust = new X509TrustManagerExtensions(x509);
        }
        return platformTrust;
    }

    // Called by JNI only after OpenSSL checks the leaf against the fixed gateway name.
    private static void verifyPeerChain(byte[][] encoded, String host)
            throws GeneralSecurityException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate[] chain = new X509Certificate[encoded.length];
        for (int i = 0; i < encoded.length; i++) {
            chain[i] = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(encoded[i]));
        }
        platformTrust().checkServerTrusted(chain, chain[0].getPublicKey().getAlgorithm(), host);
    }
}
