# JNI_OnLoad resolves the verifier by class name and method signature.
-keep class dev.tattoo.tunnels.CampusTunnelTrust {
    private static void verifyPeerChain(byte[][], java.lang.String);
}
