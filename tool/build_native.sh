#!/bin/bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bash tool/build_native.sh --install | --install-android | --deps-only

Both install modes require Go and pkg-config. Output goes under build/ unless
TATTOO_TUNNEL_PROJECT_ROOT points to a consuming Flutter project.
--install uses Xcode on Apple Silicon to build arm64 iOS device and simulator
archives and dynamic libraries (iOS 15.0+), plus the static archive link settings.
--install-android builds an arm64-v8a library (API 24+) with the Android NDK on
Apple Silicon or x86_64 Linux. Select the NDK with ANDROID_NDK_HOME, the consuming
project's android/local.properties, ANDROID_HOME, or ANDROID_SDK_ROOT.
--deps-only builds and link-checks the iOS C dependencies without installing.
EOF
}

case ${1:-} in
  --install|--install-android|--deps-only) [[ $# == 1 ]] || { usage >&2; exit 2; }; mode=$1 ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
case "$(uname -s):$(uname -m)" in
  Darwin:arm64)
    ndk_host=darwin-x86_64
    jobs=$(sysctl -n hw.logicalcpu)
    ;;
  Linux:x86_64)
    if [[ $mode != --install-android ]]; then
      echo 'Build iOS archives on an Apple Silicon Mac.' >&2
      exit 1
    fi
    ndk_host=linux-x86_64
    jobs=$(nproc)
    ;;
  *)
    echo 'Use Apple Silicon macOS, or x86_64 Linux for Android.' >&2
    exit 1
    ;;
esac

required=(pkg-config make /usr/bin/perl curl shasum)
if [[ $mode != --install-android ]]; then required+=(xcrun); fi
if [[ $mode != --deps-only ]]; then required+=(go); fi
for executable in "${required[@]}"; do
  command -v "$executable" >/dev/null || { echo "Missing executable: $executable" >&2; exit 1; }
done
root=$(cd "$(dirname "$0")/.." && pwd -P)

minimum=15.0
project=${TATTOO_TUNNEL_PROJECT_ROOT:-"$root/build"}
cache=${TATTOO_TUNNEL_CACHE_DIR:-"$root/tmp/downloads"}
flutter=$project/ios/Flutter
# Autoconf, OpenSSL's makefiles, and cgo all receive paths without spaces.
work=$(mktemp -d /tmp/tattoo-campus-tunnel.XXXXXXXX)
install_dir=
config_file=
cleanup() {
  rm -rf "$work"
  if [[ -n $install_dir ]]; then rm -rf "$install_dir"; fi
  if [[ -n $config_file ]]; then rm -f "$config_file"; fi
}
trap cleanup EXIT
mkdir -p "$cache"

verify() {
  local actual
  actual=$(shasum -a 256 < "$1")
  [[ ${actual%% *} == "$2" ]]
}

fetch() {
  local name=$1 digest=$2 url=$3
  if [[ -f $cache/$name ]]; then
    verify "$cache/$name" "$digest" || { echo "Checksum mismatch: $cache/$name" >&2; exit 1; }
    return
  fi
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --output "$work/$name" "$url"
  verify "$work/$name" "$digest" || { echo "Checksum mismatch: $url" >&2; exit 1; }
  mv "$work/$name" "$cache/$name"
}

# OpenSSL's official published .sha256; OpenConnect's official release was
# verified against the publisher's PGP fingerprint BE07D9FD54809AB2C4B0FF5F63762CDA67E2F359.
openssl=openssl-3.5.10
openconnect=openconnect-9.21
fetch "$openssl.tar.gz" 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 \
  "https://github.com/openssl/openssl/releases/download/$openssl/$openssl.tar.gz"
fetch "$openconnect.tar.gz" 5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58 \
  "https://www.infradead.org/openconnect/download/$openconnect.tar.gz"

patch_openconnect() {
  # Changes apply only to the authenticated, pinned release in the scratch dir.
  # Reject SAML, never replay a credential POST, and run gateway prelogin
  # even if the portal login succeeded. Retain the TLS checks and form callback.
  /usr/bin/perl - "$1" <<'PERL'
use strict;
use warnings;
use File::Spec::Functions qw(catfile);
my $dir = shift;
sub amend {
    my ($file, @changes) = @_;
    my $path = catfile($dir, $file);
    open my $in, '<', $path or die "$path: $!";
    my $source = do { local $/; <$in> };
    close $in or die "$path: $!";
    for my $change (@changes) {
        my ($before, $after) = @$change;
        my $count = ($source =~ s/$before/$after/g);
        die "$file: expected exactly one match for $before\n" if $count != 1;
    }
    open my $out, '>', $path or die "$path: $!";
    print {$out} $source or die "$path: $!";
    close $out or die "$path: $!";
}

amend 'auth-globalprotect.c',
    [qr/^\tchar \*s = NULL, \*saml_method = NULL, \*saml_path = NULL;\n/m, ''],
    [qr/^\t\txmlnode_get_val\(xml_node, "saml-request", &s\);\n\t\txmlnode_get_val\(xml_node, "saml-auth-method", &saml_method\);/m, <<'C' =~ s/\n\z//r],
		if (xmlnode_is_named(xml_node, "saml-request") ||
		    xmlnode_is_named(xml_node, "saml-auth-method")) {
			result = -EPERM;
			goto out;
		}
C
    [qr/^\tif \(saml_method && s\) \{\n.*?^\t\}\n\n/ms, ''],
    [qr/saml_path \? OC_FORM_OPT_SSO_USER : OC_FORM_OPT_TEXT/, 'OC_FORM_OPT_TEXT'],
    [qr/^\tif \(saml_path\)\n\t\topt2->type = OC_FORM_OPT_SSO_TOKEN;\n\telse if /m, "\tif "],
    [qr/^\tfree\(saml_method\);\n\tfree\(saml_path\);\n/m, ''],
    [qr/^\tint result, blind_retry = 0;/m, "\tint result;"],
    [qr/^\t\/\* Ask the user to fill in the auth form; repeat as necessary \*\//m,
     "\t/* Obtain the portal and gateway password forms separately. */"],
    [qr/^\t\tif \(!vpninfo->no_external_auth\)\n\t\t\tbuf_append\(request_body, "cas-support=yes"\);\n/m, ''],
    [qr/, &xml_buf, NULL, HTTP_REDIRECT\);/, ', &xml_buf, NULL, HTTP_NO_FLAGS);'],
    [qr/^\tgot_form:\n/m, ''],
    [qr/^\t\t\/\* Coming back from SAML.*?^\treplay_form:\n/ms, ''],
    [qr/^\t\tif \(ctx->portal_userauthcookie\)\n.*?^\t\t\tappend_opt\(request_body, "portal-prelogonuserauthcookie", ctx->portal_prelogonuserauthcookie\);\n/ms, ''],
    [qr/^\t\tif \(result == -EACCES\) \{.*?^\t\t\}\n/ms, <<'C'],
		if (result || !portal)
			break;

		/* Honor the advertised gateway's own prelogin policy. */
		portal = 0;
		free_auth_form(ctx->form);
		ctx->form = NULL;
C
    [qr/^int gpst_bye\(struct openconnect_info \*vpninfo, const char \*reason\)\n\{\n/m, <<'C'],
int gpst_bye(struct openconnect_info *vpninfo, const char *reason)
{
	/* An unbounded logout request must not keep a stopped session alive. */
	if (!vpninfo->reconnect_timeout)
		return 0;

C
    [qr/^static int challenge_cb\(.*?^\}\n/ms, <<'C'];
static int challenge_cb(struct openconnect_info *vpninfo, char *prompt, char *inputStr, void *cb_data)
{
	/* Tattoo only supports standard password forms, not MFA challenges. */
	return -EPERM;
}
C

amend 'openconnect-internal.h',
    [qr/^\tchar \*csd_token;$/m, <<'C' =~ s/\n\z//r];
	char *csd_token;
	const char *tattoo_hip_user, *tattoo_hip_os_release;
	int tattoo_hip_failed;
C

amend 'gpst.c',
    [qr/^static int parse_hip_report_check\(.*?^\}\n/ms, "#include \"hip_report.inc\"\n"],
    [qr/^\tint i;\n\n\tif \(vpninfo->csd_token\).*?^\topenconnect_md5\(md5, buf->data, buf->pos\);/ms, <<'C' =~ s/\n\z//r],
	int i, result;

	if (vpninfo->csd_token)
		return 0;

	/* Preserve the stock checksum when reporting is disabled. Each platform
	 * has its own checksum namespace, keyed by its stable facts. The gateway
	 * keys on the assigned IP separately; generation time varies. */
	buf = buf_alloc();
	filter_opts(buf, vpninfo->cookie, "authcookie,preferred-ip,preferred-ipv6", 0);
	const struct hip_platform *platform = vpninfo->tattoo_hip_os_release
		? hip_platform_for(vpninfo->platname) : NULL;
	if (platform) {
		buf_append(buf, "%s", platform->checksum_suffix);
		append_opt(buf, "tattoo-hip-user", vpninfo->tattoo_hip_user);
		append_opt(buf, "tattoo-hip-release", vpninfo->tattoo_hip_os_release);
	}
	result = buf_error(buf);
	if (!result)
		result = openconnect_md5(md5, buf->data, buf->pos);
	if (result) {
		buf_free(buf);
		return result;
	}
	vpninfo->csd_token = malloc(MD5_SIZE * 2 + 1);
	if (!vpninfo->csd_token) {
		buf_free(buf);
		return -ENOMEM;
	}
C
    [qr/^out:\n\treturn buf_free\(buf\);\n\}\n\n\/\* check if HIP/m,
     "	return buf_free(buf);\n}\n\n/* check if HIP"],
    [qr/^\tvpninfo->urlpath = strdup\(report \? "ssl-vpn\/hipreport\.esp" : "ssl-vpn\/hipreportcheck\.esp"\);$/m, <<'C' =~ s/\n\z//r],
	vpninfo->urlpath = strdup(report ? "ssl-vpn/hipreport.esp" : "ssl-vpn/hipreportcheck.esp");
	if (!vpninfo->urlpath) {
		vpninfo->urlpath = orig_path;
		result = -ENOMEM;
		goto out;
	}
C
    [qr/^\tif \(result >= 0\)\n\t\tresult = gpst_xml_or_error\(vpninfo, xml_buf, report \? NULL : parse_hip_report_check, NULL, NULL\);/m,
     "\tif (result >= 0)\n\t\tresult = parse_hip_response(xml_buf, result, report != NULL);"],
    [qr/^static int run_hip_script\(.*?^\}\n\n/ms, <<'C'],
/* The adapter requires the pinned fail-closed policy, not a system library. */
int tattoo_openconnect_policy_v3(void);
int tattoo_openconnect_policy_v3(void) { return 3; }

void tattoo_openconnect_set_hip_facts(struct openconnect_info *vpninfo,
                                    const char *user, const char *os_release);
void tattoo_openconnect_set_hip_facts(struct openconnect_info *vpninfo,
                                    const char *user, const char *os_release)
{
	/* Set once before authentication. Both strings are owned by the adapter
	 * and outlive the initial handshake and subsequent HIP rechecks. */
	vpninfo->tattoo_hip_user = user;
	vpninfo->tattoo_hip_os_release = os_release;
}

int tattoo_openconnect_hip_failed(const struct openconnect_info *vpninfo);
int tattoo_openconnect_hip_failed(const struct openconnect_info *vpninfo)
{
	return vpninfo->tattoo_hip_failed;
}

static int submit_hip_report(struct openconnect_info *vpninfo)
{
	if (!vpninfo->tattoo_hip_os_release)
		return -EPERM;
	xmlBufferPtr report = build_hip_report(
		hip_platform_for(vpninfo->platname), vpninfo->tattoo_hip_user,
		vpninfo->tattoo_hip_os_release, vpninfo->localname, vpninfo->ip_info.addr,
		vpninfo->ip_info.addr6, vpninfo->csd_token, time(NULL));
	if (!report)
		return -EPERM;
	int result = check_or_submit_hip_report(vpninfo, (const char *)xmlBufferContent(report));
	xmlBufferFree(report);
	return result;
}

C
    [qr/^\tif \(ret == -EAGAIN\) \{\n\t\tvpn_progress\(vpninfo, PRG_DEBUG,\n\s+_\("Gateway says HIP report submission is needed\.\\n"\)\);\n\t\tret = run_hip_script\(vpninfo\);/m, <<'C' =~ s/\n\z//r],
	if (ret == 1) {
		vpn_progress(vpninfo, PRG_INFO, "Tattoo: gateway requires HIP\n");
		ret = submit_hip_report(vpninfo);
		vpninfo->tattoo_hip_failed = ret != 0;
	} else if (ret == -EPERM) {
		vpninfo->tattoo_hip_failed = 1;
C
    [qr/^\tret = gpst_get_config\(vpninfo\);/m,
     qq{\tret = gpst_get_config(vpninfo);\n\tvpn_progress(vpninfo, PRG_INFO, "Tattoo: getconfig result %d\\n", ret);}],
    [qr/\t\/\* Always check HIP after getting configuration \*\/\n\tret = check_and_maybe_submit_hip_report\(vpninfo\);/m, <<'C' =~ s/\n\z//r],
	/* Always check HIP after getting configuration */
	ret = check_and_maybe_submit_hip_report(vpninfo);
	vpn_progress(vpninfo, PRG_INFO, "Tattoo: HIP check result %d\n", ret);
C
    [qr/\tret = gpst_connect\(vpninfo\);\n\nout:/m, <<'C' =~ s/\n\z//r],
	ret = gpst_connect(vpninfo);
	vpn_progress(vpninfo, PRG_INFO, "Tattoo: HTTPS tunnel result %d\n", ret);

out:
C
    [qr/\t\tint status = check_http_status\(buf, ret\);/m, <<'C' =~ s/\n\z//r],
		int status = check_http_status(buf, ret);
		vpn_progress(vpninfo, PRG_INFO, "Tattoo: HTTPS tunnel HTTP status %d\n", status);
C
    [qr/^\tdo_reconnect:\n\t\tret = ssl_reconnect\(vpninfo\);/m,
     "\tdo_reconnect:\n\t\tret = vpninfo->reconnect_timeout ? ssl_reconnect(vpninfo) : -ETIMEDOUT;"];

amend 'http.c',
    [qr/^\t\tvpninfo->proto->add_http_headers\(vpninfo, buf\);$/m, <<'C' =~ s/\n\z//r],
		vpninfo->proto->add_http_headers(vpninfo, buf);

	/* Fixed build provenance on the portal prelogin request only. */
	if (vpninfo->port == 443 && !strcmp(vpninfo->hostname, "vpn.ntut.edu.tw") &&
	    !strcmp(method, "POST") && vpninfo->urlpath &&
	    !strncmp(vpninfo->urlpath, "global-protect/prelogin.esp?",
	             sizeof("global-protect/prelogin.esp?") - 1))
		buf_append(buf, "X-Client-Revision: 19fe5d654ca4750e\r\n");
C
    [qr/^\t\trq_retry = 1;/m,
     "\t\trq_retry = vpninfo->proto->obtain_cookie != gpst_obtain_cookie || strcmp(method, \"POST\");"],
    [qr/^\tif \(result == 401 && vpninfo->try_http_auth\)/m,
     "\tif (result == 401 && vpninfo->try_http_auth && vpninfo->proto->obtain_cookie != gpst_obtain_cookie)"],
    [qr/^\tif \(result != 200 && vpninfo->redirect_url\) \{/m, <<'C' =~ s/\n\z//r];
	if (result != 200 && vpninfo->redirect_url) {
		/* The portal's gateway selection is handled by the authenticated form,
		 * not by replaying HTTP redirects. */
		if (vpninfo->proto->obtain_cookie == gpst_obtain_cookie) {
			result = -EPERM;
			goto out;
		}
C

amend 'library.c',
    [qr/^\tvpninfo->cmd_fd = -1;$/m, "\tvpninfo->cmd_fd = -1;\n\tvpninfo->cmd_fd_write = -1;"];

amend 'openssl.c',
    [qr/^int openconnect_md5\(unsigned char \*result, void \*data, int len\)\n\{.*?^\}/ms, <<'C' =~ s/\n\z//r],
int openconnect_md5(unsigned char *result, void *data, int len)
{
	return EVP_Digest(data, len, result, NULL, EVP_md5(), NULL) == 1 ? 0 : -EIO;
}
C
    [qr/^\tfor \(i = 0; i < cert_list_size; i\+\+, p\+\+\) \{/m,
     "\tvpninfo->cert_list_size = cert_list_size;\n\tfor (i = 0; i < cert_list_size; i++, p++) {"];
PERL
}

prepare_dependencies() {
  local base=$1
  mkdir -p "$base/prefix/lib/pkgconfig"
  tar -xf "$cache/$openssl.tar.gz" -C "$base"
  tar -xf "$cache/$openconnect.tar.gz" -C "$base"
  cp "$root/native/hip_report.inc" "$base/$openconnect/"
  patch_openconnect "$base/$openconnect"

  unset IPHONEOS_DEPLOYMENT_TARGET MACOSX_DEPLOYMENT_TARGET SDKROOT \
    CFLAGS CPPFLAGS LDFLAGS LIBS CPATH C_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_SYSROOT_DIR
  PKG_CONFIG=$(command -v pkg-config)
  export PKG_CONFIG
  export PKG_CONFIG_PATH=$base/prefix/lib/pkgconfig
  export PKG_CONFIG_LIBDIR=$PKG_CONFIG_PATH
}

build_openssl() {
  local base=$1 label=$2 ssl_target=$3 ssl_src=$1/$openssl
  shift 3
  echo "Building OpenSSL for ${label}…"
  (
    cd "$ssl_src" &&
    /usr/bin/perl -MExtUtils::MakeMaker Configure "$ssl_target" "$@" \
      no-shared no-module no-dso no-tests no-apps no-docs > "$base/openssl.log" 2>&1 &&
    make -j "$jobs" build_libs >> "$base/openssl.log" 2>&1
  ) || { tail -n 80 "$base/openssl.log" >&2; exit 1; }

  cat > "$PKG_CONFIG_PATH/openssl.pc" <<EOF
Name: OpenSSL
Description: Pinned static OpenSSL for $label
Version: ${openssl#openssl-}
Libs: -L$ssl_src -lssl -lcrypto
Cflags: -I$ssl_src/include
EOF
}

build_openconnect() {
  local base=$1 label=$2 host=$3
  shift 3
  echo "Building OpenConnect for ${label}…"
  (
    cd "$base/$openconnect" &&
    CFLAGS=-O2 ./configure --build="$(/bin/sh ./config.guess)" --host="$host" \
      --prefix="$base/prefix" --enable-static --disable-shared --disable-nls \
      --with-openssl --without-gnutls --with-builtin-json --without-lz4 \
      --without-libproxy --without-stoken --without-libpcsclite --without-libpskc \
      --without-gssapi --without-external-browser --with-vpnc-script=/dev/null "$@" \
      > "$base/openconnect.log" 2>&1 &&
    make -j "$jobs" libopenconnect.la >> "$base/openconnect.log" 2>&1 &&
    make install-libLTLIBRARIES install-includeHEADERS install-pkgconfigDATA >> "$base/openconnect.log" 2>&1
  ) || { tail -n 80 "$base/openconnect.log" >&2; exit 1; }

  # Used to link every OpenConnect object against the target SDK. Never run it.
  cat > "$base/link.c" <<'EOF'
int tattoo_openconnect_policy_v3(void);
int main(void) { return tattoo_openconnect_policy_v3() != 3; }
EOF
}

build_sdk() (
  local sdk=$1 ssl_target=$2 target=$3
  local base=$work/$sdk sdkroot clang prefix ssl_src link_flags archive
  local -a platform_flags
  sdkroot=$(xcrun --sdk "$sdk" --show-sdk-path)
  clang=$(xcrun --sdk "$sdk" --find clang)
  prefix=$base/prefix
  ssl_src=$base/$openssl
  prepare_dependencies "$base"

  # Match the target in every C compilation, including cgo's runtime objects.
  cat > "$base/cc" <<EOF
#!/bin/sh
exec "$clang" --target=$target -isysroot "$sdkroot" "\$@"
EOF
  chmod +x "$base/cc"
  export CC=$base/cc
  AR=$(xcrun --sdk "$sdk" --find ar)
  RANLIB=$(xcrun --sdk "$sdk" --find ranlib)
  export AR RANLIB

  build_openssl "$base" "$sdk ($target)" "$ssl_target"

  # Apple's SDK ships libxml2 headers and stub dylibs without pkg-config files.
  cat > "$PKG_CONFIG_PATH/libxml-2.0.pc" <<EOF
Name: libxml2
Description: Xcode SDK libxml2
Version: 2.0
Libs: -lxml2
Cflags: -I"$sdkroot/usr/include/libxml2"
EOF
  build_openconnect "$base" "$sdk ($target)" aarch64-apple-darwin
  platform_flags=(-lxml2 -lz -liconv -lresolv -framework Security -framework CoreFoundation)
  "$CC" -Wl,-fatal_warnings "$base/link.c" "-Wl,-force_load,$prefix/lib/libopenconnect.a" \
    "$ssl_src/libssl.a" "$ssl_src/libcrypto.a" "${platform_flags[@]}" -o "$base/link"
  echo "Verified dependency link for $sdk."
  if [[ $mode == --deps-only ]]; then return; fi

  echo "Building Tattoo Go C archive for ${sdk}…"
  mkdir -p "$work/package/$sdk"
  link_flags=$("$PKG_CONFIG" --static --libs openconnect)
  (
    cd "$root/native"
    GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CGO_CPPFLAGS= CGO_CFLAGS=-O2 \
      CGO_LDFLAGS="$link_flags ${platform_flags[*]}" GOFLAGS= GOWORK=off \
      go build -mod=readonly -trimpath -buildmode=c-archive -o "$base/tattoo.a" .
  )
  archive=$work/package/$sdk/libTattooCampusTunnel.a
  xcrun --sdk "$sdk" libtool -static -o "$archive" "$base/tattoo.a" \
    "$prefix/lib/libopenconnect.a" "$ssl_src/libssl.a" "$ssl_src/libcrypto.a"
  # Verify the ABI and dyld exports without a native caller. Dart looks the
  # symbols up by name, so Xcode must pull them in even with dead stripping.
  cat > "$base/abi.c" <<'EOF'
#include "tattoo.h"
_Static_assert(__builtin_types_compatible_p(__typeof__(&TattooCampusStartV2),
    int32_t (*)(char *, char *, char *, char *, char *)), "Unexpected start signature");
_Static_assert(__builtin_types_compatible_p(__typeof__(&TattooCampusStop),
    void (*)(void)), "Unexpected stop signature");
int main(void) { return 0; }
EOF
  "$CC" -Wl,-fatal_warnings,-dead_strip,-u,_TattooCampusStartV2,-u,_TattooCampusStop \
    "$base/abi.c" -I"$base" -I"$root/native" -I"$prefix/include" \
    "$archive" "${platform_flags[@]}" -o "$base/abi"
  xcrun --sdk "$sdk" dyld_info -exports "$base/abi" |
    awk '
      $NF == "_TattooCampusStartV2" { start = 1 }
      $NF == "_TattooCampusStop" { stop = 1 }
      END {
        if (!start || !stop) {
          print "Expected TattooCampusStartV2 and TattooCampusStop dyld exports" > "/dev/stderr"
          exit 1
        }
      }'
  echo "Verified FFI ABI and dyld exports for $sdk."

  local dylib=$work/package/$sdk/libtattoo_campus_tunnel.dylib platform=IOS
  if [[ $sdk == iphonesimulator ]]; then platform=IOSSIMULATOR; fi
  "$CC" -dynamiclib -install_name '@rpath/libtattoo_campus_tunnel.dylib' \
    -Wl,-fatal_warnings,-dead_strip,-u,_TattooCampusStartV2,-u,_TattooCampusStop \
    -Wl,-exported_symbol,_TattooCampusStartV2,-exported_symbol,_TattooCampusStop \
    "$archive" "${platform_flags[@]}" -o "$dylib"
  [[ $(xcrun lipo -archs "$dylib") == arm64 ]]
  [[ $(xcrun vtool -show-build "$dylib" | awk '$1 == "platform" { print $2 }') == "$platform" ]]
  [[ $(xcrun nm -gUj "$dylib" | LC_ALL=C sort) == $'_TattooCampusStartV2\n_TattooCampusStop' ]]
  echo "Verified arm64 $platform dynamic library."
)

android_ndk() {
  local sdk path
  path=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${NDK_HOME:-}}}
  if [[ -z $path && -f $project/android/local.properties ]]; then
    path=$(sed -n 's/^ndk\.dir=//p' "$project/android/local.properties")
    sdk=$(sed -n 's/^sdk\.dir=//p' "$project/android/local.properties")
  fi
  if [[ -z $path ]]; then
    sdk=${sdk:-${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}}
    if [[ -n $sdk && -d $sdk/ndk ]]; then
      # Select the newest installed side-by-side NDK with a complete toolchain.
      local revision
      while IFS= read -r revision; do
        [[ -x $sdk/ndk/$revision/toolchains/llvm/prebuilt/$ndk_host/bin/$1-clang ]] || continue
        path=$sdk/ndk/$revision
        break
      done < <(cd "$sdk/ndk" && printf '%s\n' [0-9]* | sort -t . -k1,1nr -k2,2nr -k3,3nr)
    fi
  fi
  if [[ -z $path || ! -x $path/toolchains/llvm/prebuilt/$ndk_host/bin/$1-clang ]]; then
    echo 'Android NDK arm64/API 24 compiler not found; set ANDROID_NDK_HOME to an installed NDK.' >&2
    return 1
  fi
  (cd "$path" && pwd -P)
}

verify_android_library() {
  local bin=$1 library=$2
  "$bin/llvm-readelf" --file-header --program-headers --dynamic --wide "$library" |
    /usr/bin/perl -ne '
      $class = 1 if /^\s*Class:\s+ELF64\b/;
      $machine = 1 if /^\s*Machine:\s+AArch64\b/;
      $type = 1 if /^\s*Type:\s+DYN\b/;
      if (/^\s*LOAD\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+).*?\s+(0x[0-9a-f]+)\s*$/i) {
        ++$loads;
        $bad_alignment = 1 if hex($3) < 16384 || (hex($2) - hex($1)) % 16384;
      }
      if (/\(NEEDED\).*\[([^\]]+)\]/ && $1 !~ /^lib(?:c|dl|log|m|z)\.so$/) {
        warn "Unexpected Android dependency: $1\n";
        $bad_dependency = 1;
      }
      END {
        die "Expected a 64-bit AArch64 shared library with 16 KiB-aligned load segments\n"
          unless $class && $machine && $type && $loads && !$bad_alignment;
        exit 1 if $bad_dependency;
      }'
  "$bin/llvm-nm" --dynamic --defined-only --format=posix "$library" |
    awk '
      { seen[$1] = 1 }
      END {
        if (!seen["JNI_OnLoad"] || !seen["TattooCampusStartV2"] || !seen["TattooCampusStop"]) {
          print "Expected JNI_OnLoad, TattooCampusStartV2, and TattooCampusStop exports" > "/dev/stderr"
          exit 1
        }
      }'
}

build_android() {
  local api=24 host=aarch64-linux-android base=$work/android
  local target ndk bin prefix xml_src ssl_src library destination link_flags
  local -a platform_flags
  target=$host$api
  ndk=$(android_ndk "$target")
  prefix=$base/prefix
  ssl_src=$base/$openssl
  library=$base/libtattoo_campus_tunnel.so
  destination=$project/android/app/campusTunnelJniLibs/arm64-v8a

  # libxml2's official published .sha256sum in the GNOME release directory.
  local libxml=libxml2-2.15.4
  fetch "$libxml.tar.xz" 98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821 \
    "https://download.gnome.org/sources/libxml2/2.15/$libxml.tar.xz"
  prepare_dependencies "$base"
  tar -xf "$cache/$libxml.tar.xz" -C "$base"
  xml_src=$base/$libxml

  # Keep SDK paths containing spaces out of Autoconf, OpenSSL, and cgo flags.
  ln -s "$ndk" "$base/ndk"
  export ANDROID_NDK_ROOT=$base/ndk
  bin=$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$ndk_host/bin
  export PATH="$bin:$PATH"
  export CC=$bin/$target-clang AR=$bin/llvm-ar RANLIB=$bin/llvm-ranlib
  unset CROSS_SYSROOT CROSS_COMPILE

  build_openssl "$base" "Android ($target)" android-arm64 "-D__ANDROID_API__=$api"

  echo "Building libxml2 for Android ($target)…"
  (
    cd "$xml_src" &&
    CFLAGS=-O2 ./configure --build="$(/bin/sh ./config.guess)" --host="$host" --prefix="$prefix" \
      --enable-static --disable-shared --with-pic --with-minimum --with-html --with-output --with-threads \
      > "$base/libxml2.log" 2>&1 &&
    make -j "$jobs" libxml2.la >> "$base/libxml2.log" 2>&1 &&
    make install-libLTLIBRARIES install-pkgconfigDATA >> "$base/libxml2.log" 2>&1 &&
    make -C include/libxml install-data >> "$base/libxml2.log" 2>&1
  ) || { tail -n 80 "$base/libxml2.log" >&2; exit 1; }

  build_openconnect "$base" "Android ($target)" "$host" --with-pic
  platform_flags=(-lz -llog -ldl -lm)
  "$CC" -Wl,--fatal-warnings "$base/link.c" -Wl,--whole-archive \
    "$prefix/lib/libopenconnect.a" -Wl,--no-whole-archive \
    "$ssl_src/libssl.a" "$ssl_src/libcrypto.a" "$prefix/lib/libxml2.a" \
    "${platform_flags[@]}" -o "$base/link"
  echo 'Verified Android API 24 dependency link.'

  echo 'Building Tattoo Go shared library for Android (arm64-v8a)…'
  link_flags=$("$PKG_CONFIG" --static --libs openconnect)
  (
    cd "$root/native"
    GOOS=android GOARCH=arm64 CGO_ENABLED=1 CGO_CPPFLAGS= CGO_CFLAGS=-O2 \
      CGO_LDFLAGS="$link_flags ${platform_flags[*]}" GOFLAGS= GOWORK=off \
      go build -mod=readonly -trimpath -buildmode=c-shared \
        -ldflags='-extldflags=-Wl,-z,defs,-z,max-page-size=16384,--exclude-libs,ALL' \
        -o "$library" .
  )
  verify_android_library "$bin" "$library"
  echo 'Verified Android arm64-v8a ELF, 16 KiB load segments, FFI and TLS verifier exports.'

  mkdir -p "$destination"
  install_dir=$(mktemp -d "$destination/.campus-tunnel.XXXXXXXX")
  cp "$library" "$install_dir/"
  mv "$install_dir/${library##*/}" "$destination/"
  rmdir "$install_dir"
  echo "Installed ${destination#"$project"/}/${library##*/}."
}

if [[ $mode == --install-android ]]; then
  build_android
  exit 0
fi

build_sdk iphoneos ios64-xcrun "arm64-apple-ios$minimum"
build_sdk iphonesimulator iossimulator-arm64-xcrun "arm64-apple-ios$minimum-simulator"
[[ $mode == --install ]] || exit 0

# Publish complete archives before enabling the optional include. Write the
# opt-in file last so a failed first build never opts Runner into a partial link.
mkdir -p "$flutter"
install_dir=$(mktemp -d "$flutter/.campus-tunnel.XXXXXXXX")
config_file=$(mktemp "$flutter/.campus-tunnel.XXXXXXXX")
cp -R "$work/package/." "$install_dir/"
mkdir -p "$flutter/CampusTunnel/iphoneos" "$flutter/CampusTunnel/iphonesimulator"
for sdk in iphoneos iphonesimulator; do
  mv "$install_dir/$sdk/libTattooCampusTunnel.a" \
    "$install_dir/$sdk/libtattoo_campus_tunnel.dylib" "$flutter/CampusTunnel/$sdk/"
done
cat > "$config_file" <<'EOF'
// Generated by tattoo_tunnels. Delete to omit the native tunnel.
// Keep the FFI entry points live without native callers.
CAMPUS_TUNNEL_FFI_LDFLAGS = -Wl,-u,_TattooCampusStartV2,-u,_TattooCampusStop
OTHER_LDFLAGS[sdk=iphoneos*] = $(inherited) $(CAMPUS_TUNNEL_FFI_LDFLAGS) "$(SRCROOT)/Flutter/CampusTunnel/iphoneos/libTattooCampusTunnel.a" -lxml2 -lz -liconv -lresolv -framework Security -framework CoreFoundation
OTHER_LDFLAGS[sdk=iphonesimulator*] = $(inherited) $(CAMPUS_TUNNEL_FFI_LDFLAGS) "$(SRCROOT)/Flutter/CampusTunnel/iphonesimulator/libTattooCampusTunnel.a" -lxml2 -lz -liconv -lresolv -framework Security -framework CoreFoundation
EOF
mv "$config_file" "$flutter/CampusTunnel.xcconfig"
echo "Installed iOS campus tunnel archives, dynamic libraries, and link settings in $flutter."
