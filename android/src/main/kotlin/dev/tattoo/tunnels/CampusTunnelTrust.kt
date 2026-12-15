package dev.tattoo.tunnels

import android.net.http.X509TrustManagerExtensions
import androidx.annotation.Keep
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

// JNI_OnLoad looks up this class and its verifier by name.
@Keep
internal object CampusTunnelTrust {
    fun loadNativeLibrary() {
        // Dart FFI opens the same library but does not call JNI_OnLoad. Load it
        // through the app class loader first to register the TLS verifier.
        try {
            System.loadLibrary("tattoo_campus_tunnel")
        } catch (_: LinkageError) {
            // Builds without the tunnel library can still start normally.
        }
    }

    private val platformTrust by lazy {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        X509TrustManagerExtensions(factory.trustManagers.filterIsInstance<X509TrustManager>().single())
    }

    // Called by JNI only after OpenSSL checks the leaf against the fixed gateway name.
    @JvmStatic
    private fun verifyPeerChain(encoded: Array<ByteArray>, host: String) {
        val factory = CertificateFactory.getInstance("X.509")
        val chain = Array(encoded.size) { i ->
            factory.generateCertificate(encoded[i].inputStream()) as X509Certificate
        }
        platformTrust.checkServerTrusted(chain, chain[0].publicKey.algorithm, host)
    }
}
