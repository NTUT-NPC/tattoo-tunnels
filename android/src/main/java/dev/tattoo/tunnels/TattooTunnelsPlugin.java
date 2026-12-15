package dev.tattoo.tunnels;

import androidx.annotation.NonNull;
import io.flutter.embedding.engine.plugins.FlutterPlugin;

public final class TattooTunnelsPlugin implements FlutterPlugin {
    @Override
    public void onAttachedToEngine(@NonNull FlutterPluginBinding binding) {
        // Dart FFI does not call JNI_OnLoad. Load through the app class loader
        // so JNI can resolve the TLS verifier before the tunnel is used.
        try {
            System.loadLibrary("tattoo_campus_tunnel");
        } catch (LinkageError ignored) {
            // Builds without a tunnel library can still start on unsupported ABIs.
        }
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {}
}
