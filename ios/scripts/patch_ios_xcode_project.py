#!/usr/bin/env python3
"""Patch the generated iOS Xcode project with the IPServer extension target."""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path


DEFAULT_PROJECT = (
    Path(__file__).resolve().parents[1]
    / "build"
    / "obstacle_bridge_ios"
    / "ios"
    / "xcode"
    / "ObstacleBridge.xcodeproj"
    / "project.pbxproj"
)

GENERATED_PACKET_TUNNEL_PROVIDER_RELATIVE = Path("GeneratedSources") / "IPServer" / "PacketTunnelProvider.swift"
GENERATED_APP_BUILD_STAMP_RELATIVE = Path("..") / ".." / ".." / "generated" / "ObstacleBridgeGeneratedBuildStamp.swift"
REPO_PACKET_TUNNEL_PROVIDER = Path(__file__).resolve().parents[2] / "swift" / "Sources" / "ObstacleBridgeiOS" / "PacketTunnelProvider.swift"
IOS_DEFAULT_MARKETING_VERSION = "0.1.0"
IOS_DEFAULT_BUILD_NUMBER = "1"

# Briefcase's iOS utility turns leading underscores in CPython extension module
# names into leading hyphens in a bundle-ID component (for example, `_zstd`
# becomes `...ios.-zstd`).  App Store Connect rejects that identifier. Keep
# the framework identifier below the app identifier and remove only those
# invalid leading hyphens.
PYTHON_UTILS_BUNDLE_ID_LINE = (
    '    FRAMEWORK_BUNDLE_ID=$(echo $PRODUCT_BUNDLE_IDENTIFIER.$FULL_MODULE_NAME | tr "_" "-")\n'
)
PYTHON_UTILS_PREVIOUS_APP_STORE_BUNDLE_ID_LINE = (
    '    FRAMEWORK_BUNDLE_ID="org.python.$(echo $FULL_MODULE_NAME | tr "_" "-" | sed \'s/^-//\')"\n'
)
PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE = (
    '    FRAMEWORK_BUNDLE_ID=$(echo $PRODUCT_BUNDLE_IDENTIFIER.$FULL_MODULE_NAME | tr "_" "-" | sed \'s/\\.-/./g\')\n'
)
PYTHON_DYLIB_INFO_TEMPLATE = Path("Support") / "Python.xcframework" / "build" / "iOS-dylib-Info-template.plist"

PYTHON_APP_STORE_CLEANUP_SCRIPT = (
    "\n"
    "# Strip CPython test/support payloads that are not needed by ObstacleBridge and\n"
    "# can cause App Store/TestFlight packaging validation to reject the archive.\n"
    'PYTHON_STDLIB="$CODESIGNING_FOLDER_PATH/python/lib/python3.14"\n'
    'rm -rf "$PYTHON_STDLIB/test" "$PYTHON_STDLIB/idlelib" "$PYTHON_STDLIB/tkinter" "$PYTHON_STDLIB/turtledemo"\n'
    'rm -rf "$CODESIGNING_FOLDER_PATH/app_packages/bin"\n'
    "for framework in _ctypes_test _testbuffer _testcapi _testclinic _testclinic_limited _testimportmultiple _testinternalcapi _testlimitedcapi _testmultiphase _testsinglephase _xxtestfuzz _remote_debugging xxlimited xxlimited_35 xxsubtype\n"
    "do\n"
    '    rm -rf "$CODESIGNING_FOLDER_PATH/Frameworks/$framework.framework"\n'
    "done\n"
)

# Briefcase's Python installer keeps an existing extension-framework directory
# on incremental builds.  A stale directory created by an older installer can
# contain its binary but no Info.plist, which Xcode rejects during app-bundle
# validation.  Restore the normal framework metadata before final signing.
PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT_LEGACY = (
    "\n"
    "# Repair stale Python extension frameworks missing required bundle metadata.\n"
    'PYTHON_DYLIB_INFO_TEMPLATE="$PROJECT_DIR/Support/Python.xcframework/build/iOS-dylib-Info-template.plist"\n'
    'for framework_path in "$CODESIGNING_FOLDER_PATH"/Frameworks/*.framework\n'
    "do\n"
    '    [ -d "$framework_path" ] || continue\n'
    '    if [ ! -f "$framework_path/Info.plist" ]; then\n'
    '        framework_name="$(basename "$framework_path" .framework)"\n'
    '        cp "$PYTHON_DYLIB_INFO_TEMPLATE" "$framework_path/Info.plist"\n'
    '        plutil -replace CFBundleExecutable -string "$framework_name" "$framework_path/Info.plist"\n'
    '        framework_bundle_id=$(echo "$PRODUCT_BUNDLE_IDENTIFIER.$framework_name" | tr "_" "-" | sed "s/\\.-/./g")\n'
    '        plutil -replace CFBundleIdentifier -string "$framework_bundle_id" "$framework_path/Info.plist"\n'
    '        /usr/bin/codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" ${OTHER_CODE_SIGN_FLAGS:-} -o runtime --timestamp=none --preserve-metadata=identifier,entitlements,flags --generate-entitlement-der "$framework_path"\n'
    "    fi\n"
    "done\n"
)

# Every copied CPython extension framework must be signed under the final
# bundle identifier in its Info.plist.  Xcode's default re-signing otherwise
# uses the extension executable name (for example `_zstd`) as the designated
# identifier, which iOS rejects when it differs from the framework bundle ID.
PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT = (
    "\n"
    "# Ensure Python extension framework metadata and code-sign identifiers agree.\n"
    'PYTHON_DYLIB_INFO_TEMPLATE="$PROJECT_DIR/Support/Python.xcframework/build/iOS-dylib-Info-template.plist"\n'
    'for framework_path in "$CODESIGNING_FOLDER_PATH"/Frameworks/*.framework\n'
    "do\n"
    '    [ -d "$framework_path" ] || continue\n'
    '    framework_name="$(basename "$framework_path" .framework)"\n'
    '    if [ ! -f "$framework_path/Info.plist" ]; then\n'
    '        cp "$PYTHON_DYLIB_INFO_TEMPLATE" "$framework_path/Info.plist"\n'
    '        plutil -replace CFBundleExecutable -string "$framework_name" "$framework_path/Info.plist"\n'
    '        framework_bundle_id=$(echo "$PRODUCT_BUNDLE_IDENTIFIER.$framework_name" | tr "_" "-" | sed "s/\\.-/./g")\n'
    '        plutil -replace CFBundleIdentifier -string "$framework_bundle_id" "$framework_path/Info.plist"\n'
    "    fi\n"
    '    framework_bundle_id="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$framework_path/Info.plist")"\n'
    '    /usr/bin/codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" ${OTHER_CODE_SIGN_FLAGS:-} -o runtime --timestamp=none --identifier "$framework_bundle_id" --preserve-metadata=entitlements,flags --generate-entitlement-der "$framework_path"\n'
    "done\n"
)

MALFORMED_PYTHON_APP_STORE_CLEANUP_SCRIPT = (
    "\n"
    "# Strip CPython test/support payloads that are not needed by ObstacleBridge and\n"
    "# can cause App Store/TestFlight packaging validation to reject the archive.\n"
    'PYTHON_STDLIB="$CODESIGNING_FOLDER_PATH/python/lib/python3.14"\n'
    'rm -rf "$PYTHON_STDLIB/test" "$PYTHON_STDLIB/idlelib" "$PYTHON_STDLIB/tkinter" "$PYTHON_STDLIB/turtledemo"\n'
    'rm -rf "$CODESIGNING_FOLDER_PATH/app_packages/bin"\n'
    "for framework in \\\n"
    "    _ctypes_test _testbuffer _testcapi _testclinic _testclinic_limited \\\n"
    "    _testimportmultiple _testinternalcapi _testlimitedcapi _testmultiphase \\\n"
    "    _testsinglephase _xxtestfuzz _remote_debugging xxlimited xxlimited_35 xxsubtype\n"
    "do\n"
    '    rm -rf "$CODESIGNING_FOLDER_PATH/Frameworks/$framework.framework"\n'
    "done\n"
)

IPSERVER_SHARED_SWIFT_SOURCES = [
    ("71C500000000000000000001", "71C500000000000000000101", "ObstacleBridgeAdminAPI.swift"),
    ("71C500000000000000000017", "71C500000000000000000117", "ObstacleBridgeAdminAuth.swift"),
    ("71C500000000000000000055", "71C500000000000000000155", "ObstacleBridgeAdminSecretRevealPolicy.swift"),
    ("71C500000000000000000047", "71C500000000000000000147", "ObstacleBridgeAdminAuthPolicy.swift"),
    ("71C50000000000000000001A", "71C50000000000000000011A", "ObstacleBridgeAdminConfigChallenge.swift"),
    ("71C500000000000000000046", "71C500000000000000000146", "ObstacleBridgeAdminConfigChallengePolicy.swift"),
    ("71C500000000000000000019", "71C500000000000000000119", "ObstacleBridgeAdminConfigSupport.swift"),
    ("71C50000000000000000001C", "71C50000000000000000011C", "ObstacleBridgeConfigSecretCodec.swift"),
    ("71C500000000000000000048", "71C500000000000000000148", "ObstacleBridgeConfigSecretPolicy.swift"),
    ("71C50000000000000000003E", "71C50000000000000000013E", "ObstacleBridgeAppleServiceCatalog.swift"),
    ("71C50000000000000000001B", "71C50000000000000000011B", "ObstacleBridgeAdminSnapshotSupport.swift"),
    ("71C500000000000000000018", "71C500000000000000000118", "ObstacleBridgeAdminWebSupport.swift"),
    ("71C500000000000000000045", "71C500000000000000000145", "ObstacleBridgeTelemetryMTLSUploader.swift"),
    ("71C500000000000000000002", "71C500000000000000000102", "ObstacleBridgeChannelMuxCodec.swift"),
    ("71C500000000000000000056", "71C500000000000000000156", "ObstacleBridgeChannelMuxEgressSequencer.swift"),
    ("71C500000000000000000058", "71C500000000000000000158", "ObstacleBridgeBoundedDataFIFO.swift"),
    ("71C500000000000000000053", "71C500000000000000000153", "ObstacleBridgeChannelMuxCompatibilityCodec.swift"),
    ("71C500000000000000000003", "71C500000000000000000103", "ObstacleBridgeSecureLinkPskCodec.swift"),
    ("71C500000000000000000004", "71C500000000000000000104", "ObstacleBridgeSecureLinkPskRuntime.swift"),
    ("71C500000000000000000005", "71C500000000000000000105", "ObstacleBridgeSecureLinkPskTransportAdapter.swift"),
    ("71C50000000000000000002A", "71C50000000000000000012A", "ObstacleBridgePeerAddressProtocolRuntime.swift"),
    ("71C500000000000000000006", "71C500000000000000000106", "ObstacleBridgeOverlayLayerTransportAdapter.swift"),
    ("71C500000000000000000059", "71C500000000000000000159", "ObstacleBridgeDeliveryFenceRuntime.swift"),
    ("71C50000000000000000001D", "71C50000000000000000011D", "ObstacleBridgeNativeServiceSpec.swift"),
    ("71C50000000000000000001E", "71C50000000000000000011E", "ObstacleBridgeNativeProxyConnections.swift"),
    ("71C50000000000000000001F", "71C50000000000000000011F", "ObstacleBridgeOverlayConnectionSupport.swift"),
    ("71C500000000000000000026", "71C500000000000000000126", "ObstacleBridgeOverlayChannelCore.swift"),
    ("71C500000000000000000050", "71C500000000000000000150", "ObstacleBridgeAppleOverlayChannelAdapter.swift"),
    ("71C500000000000000000016", "71C500000000000000000116", "ObstacleBridgePeerAddressResolver.swift"),
    ("71C500000000000000000007", "71C500000000000000000107", "ObstacleBridgeRuntimeConfig.swift"),
    ("71C500000000000000000051", "71C500000000000000000151", "ObstacleBridgeRuntimeConfigPolicy.swift"),
    ("71C500000000000000000057", "71C500000000000000000157", "ObstacleBridgeManagedLogFile.swift"),
    ("71C500000000000000000020", "71C500000000000000000120", "ObstacleBridgeChannelMuxUdpRuntime.swift"),
    ("71C500000000000000000008", "71C500000000000000000108", "ObstacleBridgeChannelMuxTunRuntime.swift"),
    ("71C500000000000000000028", "71C500000000000000000128", "ObstacleBridgeTunPing.swift"),
    ("71C500000000000000000029", "71C500000000000000000129", "ObstacleBridgeTunProbeDiagnosticsSupport.swift"),
    ("71C50000000000000000004F", "71C50000000000000000014F", "ObstacleBridgeTunProbeAddressResolver.swift"),
    ("71C500000000000000000009", "71C500000000000000000109", "ObstacleBridgeUdpOverlayCodec.swift"),
    ("71C50000000000000000000B", "71C50000000000000000010B", "ObstacleBridgeUdpOverlayPeerRuntime.swift"),
    ("71C500000000000000000021", "71C500000000000000000121", "ObstacleBridgeUdpOverlayTransportOwner.swift"),
    ("71C50000000000000000000C", "71C50000000000000000010C", "ObstacleBridgeChannelMuxTcpRuntime.swift"),
    ("71C50000000000000000000D", "71C50000000000000000010D", "ObstacleBridgeChannelMuxTCPTransportOwner.swift"),
    ("71C50000000000000000000E", "71C50000000000000000010E", "ObstacleBridgeCompressLayerRuntime.swift"),
    ("71C50000000000000000000F", "71C50000000000000000010F", "ObstacleBridgeOverlayStackPlanner.swift"),
    ("71C500000000000000000010", "71C500000000000000000110", "ObstacleBridgePacketTunnelConfiguration.swift"),
    ("71C500000000000000000052", "71C500000000000000000152", "ObstacleBridgePacketTunnelRoutePolicy.swift"),
    ("71C500000000000000000030", "71C500000000000000000130", "ObstacleBridgeBinaryCodec.swift"),
    ("71C500000000000000000038", "71C500000000000000000138", "ObstacleBridgeCore.swift"),
    ("71C500000000000000000037", "71C500000000000000000137", "ObstacleBridgeSecureLinkPSKTranscript.swift"),
    ("71C500000000000000000036", "71C500000000000000000136", "ObstacleBridgeChannelMuxFrameCodec.swift"),
    ("71C500000000000000000039", "71C500000000000000000139", "ObstacleBridgeCompression.swift"),
    ("71C500000000000000000034", "71C500000000000000000134", "ObstacleBridgeMyUDPCodec.swift"),
    ("71C500000000000000000035", "71C500000000000000000135", "ObstacleBridgeSecureLinkFrameCodec.swift"),
    ("71C500000000000000000031", "71C500000000000000000131", "ObstacleBridgeOverlayFrameCodec.swift"),
    ("71C500000000000000000032", "71C500000000000000000132", "ObstacleBridgeControlChunkCodec.swift"),
    ("71C500000000000000000033", "71C500000000000000000133", "ObstacleBridgeServiceCodec.swift"),
    ("71C50000000000000000003F", "71C50000000000000000013F", "ObstacleBridgeServiceCatalog.swift"),
    ("71C500000000000000000040", "71C500000000000000000140", "ObstacleBridgePacketModel.swift"),
    ("71C500000000000000000054", "71C500000000000000000154", "ObstacleBridgeRuntimeMetrics.swift"),
    ("71C500000000000000000042", "71C500000000000000000142", "ObstacleBridgeTelemetry.swift"),
    ("71C500000000000000000043", "71C500000000000000000143", "ObstacleBridgeTelemetrySpool.swift"),
    ("71C500000000000000000044", "71C500000000000000000144", "ObstacleBridgeTelemetryUploadPolicy.swift"),
    ("71C500000000000000000011", "71C500000000000000000111", "ObstacleBridgeWebSocketPayloadCodec.swift"),
    ("71C50000000000000000003A", "71C50000000000000000013A", "ObstacleBridgeOverlayCoordinator.swift"),
    ("71C50000000000000000003C", "71C50000000000000000013C", "ObstacleBridgeOverlayBackpressure.swift"),
    ("71C50000000000000000003B", "71C50000000000000000013B", "ObstacleBridgeOverlayEnvelope.swift"),
    ("71C50000000000000000003D", "71C50000000000000000013D", "ObstacleBridgeChannelMuxSession.swift"),
    ("71C500000000000000000012", "71C500000000000000000112", "ObstacleBridgeWebSocketOverlayRuntime.swift"),
    ("71C500000000000000000025", "71C500000000000000000125", "ObstacleBridgeWebSocketOverlayTransportOwner.swift"),
    ("71C500000000000000000013", "71C500000000000000000113", "ObstacleBridgeTcpOverlayRuntime.swift"),
    ("71C500000000000000000022", "71C500000000000000000122", "ObstacleBridgeTcpOverlayTransportOwner.swift"),
    ("71C500000000000000000023", "71C500000000000000000123", "ObstacleBridgeQuicOverlayRuntime.swift"),
    ("71C500000000000000000024", "71C500000000000000000124", "ObstacleBridgeQuicOverlayTransportOwner.swift"),
    ("71C500000000000000000014", "71C500000000000000000114", "ObstacleBridgeWebAdminServer.swift"),
    ("71C500000000000000000027", "71C500000000000000000127", "ObstacleBridgeProxyServer.swift"),
    ("71C500000000000000000049", "71C500000000000000000149", "ObstacleBridgeProxyProtocolPolicy.swift"),
    ("71C50000000000000000004A", "71C50000000000000000014A", "ObstacleBridgeOverlayConnectionPolicy.swift"),
    ("71C50000000000000000004B", "71C50000000000000000014B", "ObstacleBridgeWebAdminLiveTopicPolicy.swift"),
    ("71C50000000000000000004C", "71C50000000000000000014C", "ObstacleBridgePeerAddressPolicy.swift"),
    ("71C50000000000000000004D", "71C50000000000000000014D", "ObstacleBridgeTunProbeDiagnosticsPolicy.swift"),
    ("71C500000000000000000015", "71C500000000000000000115", "ObstacleBridgeOnboarding.swift"),
]

APP_SHARED_SWIFT_SOURCES = [
    ("71C610000000000000000024", "71C610000000000000000124", "ObstacleBridgeAdminAPI.swift"),
    ("71C610000000000000000014", "71C610000000000000000114", "ObstacleBridgeAdminAuth.swift"),
    ("71C610000000000000000055", "71C610000000000000000155", "ObstacleBridgeAdminSecretRevealPolicy.swift"),
    ("71C610000000000000000047", "71C610000000000000000147", "ObstacleBridgeAdminAuthPolicy.swift"),
    ("71C610000000000000000017", "71C610000000000000000117", "ObstacleBridgeAdminConfigChallenge.swift"),
    ("71C610000000000000000046", "71C610000000000000000146", "ObstacleBridgeAdminConfigChallengePolicy.swift"),
    ("71C610000000000000000016", "71C610000000000000000116", "ObstacleBridgeAdminConfigSupport.swift"),
    ("71C610000000000000000019", "71C610000000000000000119", "ObstacleBridgeConfigSecretCodec.swift"),
    ("71C610000000000000000048", "71C610000000000000000148", "ObstacleBridgeConfigSecretPolicy.swift"),
    ("71C61000000000000000003E", "71C61000000000000000013E", "ObstacleBridgeAppleServiceCatalog.swift"),
    ("71C610000000000000000018", "71C610000000000000000118", "ObstacleBridgeAdminSnapshotSupport.swift"),
    ("71C610000000000000000015", "71C610000000000000000115", "ObstacleBridgeAdminWebSupport.swift"),
    ("71C610000000000000000045", "71C610000000000000000145", "ObstacleBridgeTelemetryMTLSUploader.swift"),
    ("71C610000000000000000028", "71C610000000000000000128", "ObstacleBridgeChannelMuxCodec.swift"),
    ("71C610000000000000000056", "71C610000000000000000156", "ObstacleBridgeChannelMuxEgressSequencer.swift"),
    ("71C610000000000000000058", "71C610000000000000000158", "ObstacleBridgeBoundedDataFIFO.swift"),
    ("71C610000000000000000053", "71C610000000000000000153", "ObstacleBridgeChannelMuxCompatibilityCodec.swift"),
    ("71C610000000000000000001", "71C610000000000000000101", "ObstacleBridgeSecureLinkPskCodec.swift"),
    ("71C610000000000000000002", "71C610000000000000000102", "ObstacleBridgeSecureLinkPskRuntime.swift"),
    ("71C610000000000000000003", "71C610000000000000000103", "ObstacleBridgeSecureLinkPskTransportAdapter.swift"),
    ("71C61000000000000000002E", "71C61000000000000000012E", "ObstacleBridgePeerAddressProtocolRuntime.swift"),
    ("71C610000000000000000004", "71C610000000000000000104", "ObstacleBridgeOverlayLayerTransportAdapter.swift"),
    ("71C610000000000000000059", "71C610000000000000000159", "ObstacleBridgeDeliveryFenceRuntime.swift"),
    ("71C61000000000000000002A", "71C61000000000000000012A", "ObstacleBridgeTunHelperContract.swift"),
    ("71C61000000000000000004E", "71C61000000000000000014E", "ObstacleBridgeMacOSTunHelperClient.swift"),
    ("71C61000000000000000002B", "71C61000000000000000012B", "ObstacleBridgeTunHelperXPCTransport.swift"),
    ("71C610000000000000000022", "71C610000000000000000122", "ObstacleBridgeMacOSTunAdapter.swift"),
    ("71C61000000000000000002C", "71C61000000000000000012C", "ObstacleBridgeTunPing.swift"),
    ("71C61000000000000000002D", "71C61000000000000000012D", "ObstacleBridgeTunProbeDiagnosticsSupport.swift"),
    ("71C61000000000000000004F", "71C61000000000000000014F", "ObstacleBridgeTunProbeAddressResolver.swift"),
    ("71C61000000000000000001A", "71C61000000000000000011A", "ObstacleBridgeNativeServiceSpec.swift"),
    ("71C61000000000000000001B", "71C61000000000000000011B", "ObstacleBridgeNativeProxyConnections.swift"),
    ("71C61000000000000000001C", "71C61000000000000000011C", "ObstacleBridgeOverlayConnectionSupport.swift"),
    ("71C610000000000000000023", "71C610000000000000000123", "ObstacleBridgeOverlayChannelCore.swift"),
    ("71C610000000000000000050", "71C610000000000000000150", "ObstacleBridgeAppleOverlayChannelAdapter.swift"),
    ("71C610000000000000000013", "71C610000000000000000113", "ObstacleBridgePeerAddressResolver.swift"),
    ("71C610000000000000000025", "71C610000000000000000125", "ObstacleBridgeRuntimeConfig.swift"),
    ("71C610000000000000000051", "71C610000000000000000151", "ObstacleBridgeRuntimeConfigPolicy.swift"),
    ("71C610000000000000000052", "71C610000000000000000152", "ObstacleBridgePacketTunnelRoutePolicy.swift"),
    ("71C610000000000000000005", "71C610000000000000000105", "ObstacleBridgeChannelMuxUdpRuntime.swift"),
    ("71C61000000000000000001D", "71C61000000000000000011D", "ObstacleBridgeChannelMuxTunRuntime.swift"),
    ("71C610000000000000000006", "71C610000000000000000106", "ObstacleBridgeChannelMuxTcpRuntime.swift"),
    ("71C610000000000000000007", "71C610000000000000000107", "ObstacleBridgeChannelMuxTCPTransportOwner.swift"),
    ("71C610000000000000000008", "71C610000000000000000108", "ObstacleBridgeUdpOverlayCodec.swift"),
    ("71C61000000000000000000A", "71C61000000000000000010A", "ObstacleBridgeUdpOverlayPeerRuntime.swift"),
    ("71C61000000000000000000B", "71C61000000000000000010B", "ObstacleBridgeUdpOverlayTransportOwner.swift"),
    ("71C61000000000000000000C", "71C61000000000000000010C", "ObstacleBridgeCompressLayerRuntime.swift"),
    ("71C610000000000000000027", "71C610000000000000000127", "ObstacleBridgeOverlayStackPlanner.swift"),
    ("71C61000000000000000000D", "71C61000000000000000010D", "ObstacleBridgeWebSocketPayloadCodec.swift"),
    ("71C61000000000000000003A", "71C61000000000000000013A", "ObstacleBridgeOverlayCoordinator.swift"),
    ("71C61000000000000000003C", "71C61000000000000000013C", "ObstacleBridgeOverlayBackpressure.swift"),
    ("71C61000000000000000003B", "71C61000000000000000013B", "ObstacleBridgeOverlayEnvelope.swift"),
    ("71C61000000000000000003D", "71C61000000000000000013D", "ObstacleBridgeChannelMuxSession.swift"),
    ("71C610000000000000000030", "71C610000000000000000130", "ObstacleBridgeBinaryCodec.swift"),
    ("71C610000000000000000038", "71C610000000000000000138", "ObstacleBridgeCore.swift"),
    ("71C610000000000000000037", "71C610000000000000000137", "ObstacleBridgeSecureLinkPSKTranscript.swift"),
    ("71C610000000000000000036", "71C610000000000000000136", "ObstacleBridgeChannelMuxFrameCodec.swift"),
    ("71C610000000000000000039", "71C610000000000000000139", "ObstacleBridgeCompression.swift"),
    ("71C610000000000000000034", "71C610000000000000000134", "ObstacleBridgeMyUDPCodec.swift"),
    ("71C610000000000000000035", "71C610000000000000000135", "ObstacleBridgeSecureLinkFrameCodec.swift"),
    ("71C610000000000000000031", "71C610000000000000000131", "ObstacleBridgeOverlayFrameCodec.swift"),
    ("71C610000000000000000032", "71C610000000000000000132", "ObstacleBridgeControlChunkCodec.swift"),
    ("71C610000000000000000033", "71C610000000000000000133", "ObstacleBridgeServiceCodec.swift"),
    ("71C61000000000000000003F", "71C61000000000000000013F", "ObstacleBridgeServiceCatalog.swift"),
    ("71C610000000000000000040", "71C610000000000000000140", "ObstacleBridgePacketModel.swift"),
    ("71C610000000000000000054", "71C610000000000000000154", "ObstacleBridgeRuntimeMetrics.swift"),
    ("71C610000000000000000042", "71C610000000000000000142", "ObstacleBridgeTelemetry.swift"),
    ("71C610000000000000000043", "71C610000000000000000143", "ObstacleBridgeTelemetrySpool.swift"),
    ("71C610000000000000000044", "71C610000000000000000144", "ObstacleBridgeTelemetryUploadPolicy.swift"),
    ("71C61000000000000000000E", "71C61000000000000000010E", "ObstacleBridgeWebSocketOverlayRuntime.swift"),
    ("71C610000000000000000020", "71C610000000000000000120", "ObstacleBridgeWebSocketOverlayTransportOwner.swift"),
    ("71C61000000000000000000F", "71C61000000000000000010F", "ObstacleBridgeTcpOverlayRuntime.swift"),
    ("71C610000000000000000010", "71C610000000000000000110", "ObstacleBridgeTcpOverlayTransportOwner.swift"),
    ("71C61000000000000000001E", "71C61000000000000000011E", "ObstacleBridgeQuicOverlayRuntime.swift"),
    ("71C61000000000000000001F", "71C61000000000000000011F", "ObstacleBridgeQuicOverlayTransportOwner.swift"),
    ("71C610000000000000000026", "71C610000000000000000126", "ObstacleBridgeWebAdminServer.swift"),
    ("71C610000000000000000029", "71C610000000000000000129", "ObstacleBridgeProxyServer.swift"),
    ("71C610000000000000000049", "71C610000000000000000149", "ObstacleBridgeProxyProtocolPolicy.swift"),
    ("71C61000000000000000004A", "71C61000000000000000014A", "ObstacleBridgeOverlayConnectionPolicy.swift"),
    ("71C61000000000000000004B", "71C61000000000000000014B", "ObstacleBridgeWebAdminLiveTopicPolicy.swift"),
    ("71C61000000000000000004C", "71C61000000000000000014C", "ObstacleBridgePeerAddressPolicy.swift"),
    ("71C61000000000000000004D", "71C61000000000000000014D", "ObstacleBridgeTunProbeDiagnosticsPolicy.swift"),
    ("71C610000000000000000012", "71C610000000000000000112", "ObstacleBridgeOnboarding.swift"),
]

APP_SHARED_STALE_DUPLICATE_IDS = [
    ("71C600000000000000000007", "71C600000000000000000107", "ObstacleBridgeRuntimeConfig.swift"),
    ("71C600000000000000000008", "71C600000000000000000108", "ObstacleBridgeWebAdminServer.swift"),
    ("71C600000000000000000011", "71C600000000000000000111", "ObstacleBridgeOverlayStackPlanner.swift"),
]

APP_GENERATED_SWIFT_SOURCE = (
    "71C610000000000000000021",
    "71C610000000000000000121",
    "ObstacleBridgeGeneratedBuildStamp.swift",
    "../../../../build/generated/ObstacleBridgeGeneratedBuildStamp.swift",
)

CORE_WEBSOCKET_PAYLOAD_CODEC_PATH = "../../../../../swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketPayloadCodec.swift"
CORE_SWIFT_SOURCE_ROOT = "../../../../../swift/Sources/ObstacleBridgeCore"


def shared_swift_source_path(name: str) -> str:
    if name in {"ObstacleBridgeChannelMuxCodec.swift", "ObstacleBridgeChannelMuxCompatibilityCodec.swift", "ObstacleBridgeChannelMuxEgressSequencer.swift", "ObstacleBridgeBoundedDataFIFO.swift"}:
        return f"{CORE_SWIFT_SOURCE_ROOT}/{name}"
    if name == "ObstacleBridgeAdminAuthPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeAdminAuthPolicy.swift"
    if name == "ObstacleBridgeAdminAuth.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeAdminAuth.swift"
    if name == "ObstacleBridgeAdminSecretRevealPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeAdminSecretRevealPolicy.swift"
    if name == "ObstacleBridgeAdminConfigChallenge.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeAdminConfigChallenge.swift"
    if name == "ObstacleBridgeTunPing.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeTunPing.swift"
    if name == "ObstacleBridgeTunHelperContract.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeTunHelperContract.swift"
    if name == "ObstacleBridgeConfigSecretPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeConfigSecretPolicy.swift"
    if name == "ObstacleBridgeProxyProtocolPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeProxyProtocolPolicy.swift"
    if name == "ObstacleBridgeOverlayConnectionPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeOverlayConnectionPolicy.swift"
    if name == "ObstacleBridgeWebAdminLiveTopicPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeWebAdminLiveTopicPolicy.swift"
    if name == "ObstacleBridgePeerAddressPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgePeerAddressPolicy.swift"
    if name == "ObstacleBridgeTunProbeDiagnosticsPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeTunProbeDiagnosticsPolicy.swift"
    if name == "ObstacleBridgeTunProbeDiagnosticsSupport.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeTunProbeDiagnosticsSupport.swift"
    if name == "ObstacleBridgeOverlayChannelCore.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeOverlayChannelCore.swift"
    if name == "ObstacleBridgeRuntimeConfigPolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeRuntimeConfigPolicy.swift"
    if name == "ObstacleBridgeManagedLogFile.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgeManagedLogFile.swift"
    if name == "ObstacleBridgePacketTunnelRoutePolicy.swift":
        return f"{CORE_SWIFT_SOURCE_ROOT}/ObstacleBridgePacketTunnelRoutePolicy.swift"
    if name in {"ObstacleBridgeCore.swift", "ObstacleBridgeSecureLinkPSKTranscript.swift", "ObstacleBridgeWebSocketPayloadCodec.swift", "ObstacleBridgeOverlayCoordinator.swift", "ObstacleBridgeOverlayBackpressure.swift", "ObstacleBridgeOverlayEnvelope.swift", "ObstacleBridgeChannelMuxSession.swift", "ObstacleBridgeBinaryCodec.swift", "ObstacleBridgeChannelMuxFrameCodec.swift", "ObstacleBridgeCompression.swift", "ObstacleBridgeMyUDPCodec.swift", "ObstacleBridgeSecureLinkFrameCodec.swift", "ObstacleBridgeOverlayFrameCodec.swift", "ObstacleBridgeControlChunkCodec.swift", "ObstacleBridgeServiceCodec.swift", "ObstacleBridgeServiceCatalog.swift", "ObstacleBridgeAppleServiceCatalog.swift", "ObstacleBridgePacketModel.swift", "ObstacleBridgeRuntimeMetrics.swift", "ObstacleBridgeTelemetry.swift", "ObstacleBridgeTelemetrySpool.swift", "ObstacleBridgeTelemetryUploadPolicy.swift", "ObstacleBridgeUdpOverlayCodec.swift", "ObstacleBridgeAdminSnapshotSupport.swift", "ObstacleBridgeOverlayStackPlanner.swift", "ObstacleBridgeQuicOverlayRuntime.swift", "ObstacleBridgeTcpOverlayRuntime.swift", "ObstacleBridgeWebSocketOverlayRuntime.swift", "ObstacleBridgeAdminAPI.swift", "ObstacleBridgeAdminConfigChallengePolicy.swift", "ObstacleBridgeChannelMuxTcpRuntime.swift", "ObstacleBridgeChannelMuxTunRuntime.swift", "ObstacleBridgeChannelMuxUdpRuntime.swift", "ObstacleBridgeUdpOverlayPeerRuntime.swift", "ObstacleBridgeSecureLinkPskCodec.swift", "ObstacleBridgeSecureLinkPskRuntime.swift", "ObstacleBridgeSecureLinkPskTransportAdapter.swift", "ObstacleBridgeCompressLayerRuntime.swift", "ObstacleBridgePeerAddressProtocolRuntime.swift", "ObstacleBridgeOverlayLayerTransportAdapter.swift", "ObstacleBridgeDeliveryFenceRuntime.swift", "ObstacleBridgeNativeServiceSpec.swift", "ObstacleBridgeAdminWebSupport.swift", "ObstacleBridgeOnboarding.swift", "ObstacleBridgeAdminConfigSupport.swift"}:
        return f"{CORE_SWIFT_SOURCE_ROOT}/{name}"
    return f"../../../../../swift/Sources/ObstacleBridgeAppleShared/{name}"

IPSERVER_GENERATED_SWIFT_SOURCE = (
    "71C200000000000000000008",
    APP_GENERATED_SWIFT_SOURCE[1],
    APP_GENERATED_SWIFT_SOURCE[2],
)


def insert_before(text: str, marker: str, addition: str) -> str:
    if addition in text:
        return text
    if marker not in text:
        raise ValueError(f"marker not found: {marker}")
    return text.replace(marker, addition + marker, 1)


def replace_once(text: str, old: str, new: str) -> str:
    if new in text:
        return text
    if old not in text:
        raise ValueError(f"anchor block not found: {old.splitlines()[0]}")
    return text.replace(old, new, 1)


def add_app_native_crypto_source(text: str) -> str:
    required_entries = [
        "\t\t\t\t71C300000000000000000001 /* ObstacleBridgeNativeCrypto.swift in Sources */,\n",
        "\t\t\t\t71C400000000000000000001 /* ObstacleBridgeTunnelControl.swift in Sources */,\n",
    ]

    if all(entry in text for entry in required_entries):
        return text

    match = re.search(
        r"\t\t60796EE119190F4100A9926B /\* ObstacleBridge \*/ = \{\n"
        r"\t\t\tisa = PBXNativeTarget;.*?"
        r"\t\t\tbuildPhases = \(\n"
        r"(?P<phases>.*?)"
        r"\t\t\t\);",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("ObstacleBridge native target not found")

    source_phase_match = re.search(
        r"\t\t\t\t(?P<id>[0-9A-F]{24}) /\* Sources \*/,\n",
        match.group("phases"),
    )
    if not source_phase_match:
        raise ValueError("ObstacleBridge Sources build phase id not found")

    source_phase_id = source_phase_match.group("id")

    phase_match = re.search(
        rf"(?P<head>\t\t{source_phase_id} /\* Sources \*/ = \{{\n"
        rf"\t\t\tisa = PBXSourcesBuildPhase;\n"
        rf"\t\t\tbuildActionMask = 2147483647;\n"
        rf"\t\t\tfiles = \(\n)"
        rf"(?P<body>.*?)"
        rf"(?P<tail>\t\t\t\);\n"
        rf"\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        rf"\t\t\}};)",
        text,
        flags=re.DOTALL,
    )
    if not phase_match:
        raise ValueError("ObstacleBridge Sources build phase block not found")

    body = phase_match.group("body")

    for entry in required_entries:
        if entry not in body:
            body += entry

    return (
        text[:phase_match.start()]
        + phase_match.group("head")
        + body
        + phase_match.group("tail")
        + text[phase_match.end():]
    )


def remove_app_macos_host_runner_source(text: str) -> str:
    """Keep the macOS-only HostRunner out of the generated iOS target."""
    for entry in (
        "\t\t71C400000000000000000002 /* ObstacleBridgeHostRunner.swift in Sources */ = {isa = PBXBuildFile; fileRef = 71C400000000000000000011 /* ObstacleBridgeHostRunner.swift */; };\n",
        "\t\t71C400000000000000000011 /* ObstacleBridgeHostRunner.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = ObstacleBridgeHostRunner.swift; path = \"../../../../../swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunner.swift\"; sourceTree = SOURCE_ROOT; };\n",
        "\t\t\t\t71C400000000000000000002 /* ObstacleBridgeHostRunner.swift in Sources */,\n",
        "\t\t\t\t71C400000000000000000011 /* ObstacleBridgeHostRunner.swift */,\n",
    ):
        text = text.replace(entry, "")
    return text


def add_app_shared_swift_sources(text: str) -> str:
    # Upgrade projects patched before Core ownership without adding a second
    # file reference with the same deterministic identifier.
    text = text.replace(
        '../../../../native/ObstacleBridgeShared/',
        '../../../../../swift/Sources/ObstacleBridgeAppleShared/',
    )
    text = text.replace(
        'path = "../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift";',
        f'path = "{CORE_WEBSOCKET_PAYLOAD_CODEC_PATH}";',
    )
    # The compatibility facade was deleted when the Apple peer runtime moved
    # to Core. Older generated projects retain every reference, group entry,
    # and sources-phase row unless the patch removes it explicitly.
    text = re.sub(
        r"^.*ObstacleBridgeUdpOverlaySessionCodec\.swift.*\n",
        "",
        text,
        flags=re.MULTILINE,
    )
    for build_id, file_id, name in APP_SHARED_STALE_DUPLICATE_IDS:
        text = re.sub(
            rf'^\t\t{build_id} /\* {re.escape(name)} in Sources \*/ = \{{isa = PBXBuildFile; fileRef = {file_id} /\* {re.escape(name)} \*/; \}};\n',
            "",
            text,
            flags=re.MULTILINE,
        )
        text = re.sub(
            rf'^\t\t{file_id} /\* {re.escape(name)} \*/ = \{{isa = PBXFileReference; lastKnownFileType = sourcecode\.swift; name = {re.escape(name)}; path = "\.\./\.\./\.\./\.\./swift/Sources/ObstacleBridgeAppleShared/{re.escape(name)}"; sourceTree = SOURCE_ROOT; \}};\n',
            "",
            text,
            flags=re.MULTILINE,
        )

    stale_names = [name for _, _, name in APP_SHARED_SWIFT_SOURCES]
    for name in stale_names:
        text = re.sub(
            rf'^\t\t71C600000000000000000[0-9A-F]{{3}} /\* {re.escape(name)} in Sources \*/ = \{{isa = PBXBuildFile; fileRef = 71C6000000000000000001[0-9A-F]{{2}} /\* {re.escape(name)} \*/; \}};\n',
            "",
            text,
            flags=re.MULTILINE,
        )
        text = re.sub(
            rf'^\t\t71C6000000000000000001[0-9A-F]{{2}} /\* {re.escape(name)} \*/ = \{{isa = PBXFileReference; lastKnownFileType = sourcecode\.swift; name = {re.escape(name)}; path = "\.\./\.\./\.\./\.\./swift/Sources/ObstacleBridgeAppleShared/{re.escape(name)}"; sourceTree = SOURCE_ROOT; \}};\n',
            "",
            text,
            flags=re.MULTILINE,
        )

    for build_id, file_id, name in APP_SHARED_SWIFT_SOURCES:
        text = insert_before(
            text,
            "/* End PBXBuildFile section */\n",
            f"\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n",
        )
        text = insert_before(
            text,
            "/* End PBXFileReference section */\n",
            f"\t\t{file_id} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = {name}; path = \"{shared_swift_source_path(name)}\"; sourceTree = SOURCE_ROOT; }};\n",
        )

    match = re.search(
        r"(?P<head>\t\t60796EDE19190F4100A9926B /\* Sources \*/ = \{\n"
        r"\t\t\tisa = PBXSourcesBuildPhase;\n"
        r"\t\t\tbuildActionMask = 2147483647;\n"
        r"\t\t\tfiles = \(\n)"
        r"(?P<body>.*?)"
        r"(?P<tail>\t\t\t\);\n"
        r"\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        r"\t\t\};)",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("ObstacleBridge Sources build phase block not found")

    body = match.group("body")
    for build_id, _, name in APP_SHARED_STALE_DUPLICATE_IDS:
        body = re.sub(
            rf'^\t\t\t\t{build_id} /\* {re.escape(name)} in Sources \*/,\n',
            "",
            body,
            flags=re.MULTILINE,
        )
    for _, _, name in APP_SHARED_SWIFT_SOURCES:
        body = re.sub(
            rf'^\t\t\t\t71C600000000000000000[0-9A-F]{{3}} /\* {re.escape(name)} in Sources \*/,\n',
            "",
            body,
            flags=re.MULTILINE,
        )
    for build_id, _, name in APP_SHARED_SWIFT_SOURCES:
        entry = f"\t\t\t\t{build_id} /* {name} in Sources */,\n"
        if entry not in body:
            body += entry

    text = text[:match.start()] + match.group("head") + body + match.group("tail") + text[match.end():]
    return text.replace(
        'path = "../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift";',
        f'path = "{CORE_WEBSOCKET_PAYLOAD_CODEC_PATH}";',
    )


def add_app_generated_swift_source(text: str) -> str:
    build_id, file_id, name, path = APP_GENERATED_SWIFT_SOURCE
    text = insert_before(
        text,
        "/* End PBXBuildFile section */\n",
        f"\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n",
    )
    text = insert_before(
        text,
        "/* End PBXFileReference section */\n",
        f"\t\t{file_id} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = {name}; path = \"{path}\"; sourceTree = SOURCE_ROOT; }};\n",
    )

    match = re.search(
        r"(?P<head>\t\t60796EDE19190F4100A9926B /\* Sources \*/ = \{\n"
        r"\t\t\tisa = PBXSourcesBuildPhase;\n"
        r"\t\t\tbuildActionMask = 2147483647;\n"
        r"\t\t\tfiles = \(\n)"
        r"(?P<body>.*?)"
        r"(?P<tail>\t\t\t\);\n"
        r"\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        r"\t\t\};)",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("ObstacleBridge Sources build phase block not found")

    body = match.group("body")
    entry = f"\t\t\t\t{build_id} /* {name} in Sources */,\n"
    if entry not in body:
        body += entry

    return text[:match.start()] + match.group("head") + body + match.group("tail") + text[match.end():]


def add_ipserver_generated_swift_source(text: str) -> str:
    build_id, file_id, name = IPSERVER_GENERATED_SWIFT_SOURCE
    # Earlier project patches reused the IPServer build-file ID with the app
    # source label.  Remove that stale row before adding the extension-only
    # entry so Xcode does not compile the generated stamp twice.
    text = re.sub(
        rf'^\t\t{build_id} /\* {re.escape(name)} in Sources \*/ = \{{isa = PBXBuildFile; fileRef = {file_id} /\* {re.escape(name)} \*/; \}};\n',
        "",
        text,
        flags=re.MULTILINE,
    )
    text = text.replace(f"\t\t\t\t{build_id} /* {name} in Sources */,\n", "")
    text = insert_before(
        text,
        "/* End PBXBuildFile section */\n",
        f"\t\t{build_id} /* {name} in IPServer Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n",
    )

    match = re.search(
        r"(?P<head>\t\t71C200000000000000000080 /\* Sources \*/ = \{\n"
        r"\t\t\tisa = PBXSourcesBuildPhase;\n"
        r"\t\t\tbuildActionMask = 2147483647;\n"
        r"\t\t\tfiles = \(\n)"
        r"(?P<body>.*?)"
        r"(?P<tail>\t\t\t\);\n"
        r"\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        r"\t\t\};)",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("IPServer Sources build phase block not found")

    body = match.group("body")
    entry = f"\t\t\t\t{build_id} /* {name} in IPServer Sources */,\n"
    if entry not in body:
        body += entry

    return text[:match.start()] + match.group("head") + body + match.group("tail") + text[match.end():]

def add_ipserver_native_crypto_source(text: str) -> str:
    source_phase = "71C200000000000000000080 /* Sources */ = {"
    if source_phase in text:
        text = text.replace(
            "\t\t\t\t71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in Sources */,\n",
            "",
        )
        if "71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in IPServer Sources */," not in text:
            text = text.replace(
                "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n",
                "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n"
                "\t\t\t\t71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in IPServer Sources */,\n",
                1,
            )
        return text
    old = (
        "\t\t71C200000000000000000080 /* Sources */ = {\n"
        "\t\t\tisa = PBXSourcesBuildPhase;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        "\t\t\tfiles = (\n"
        "\t\t\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */,\n"
        "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n"
        "\t\t\t);\n"
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t};\n"
    )
    new = (
        "\t\t71C200000000000000000080 /* Sources */ = {\n"
        "\t\t\tisa = PBXSourcesBuildPhase;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        "\t\t\tfiles = (\n"
        "\t\t\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */,\n"
        "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n"
        "\t\t\t\t71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in IPServer Sources */,\n"
        "\t\t\t);\n"
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t};\n"
    )
    if old not in text:
        raise ValueError("IPServer sources build phase not found")
    return text.replace(old, new, 1)


def add_ipserver_packet_flow_bridge_source(text: str) -> str:
    source_phase = "71C200000000000000000080 /* Sources */ = {"
    if source_phase in text and "71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */," not in text:
        text = text.replace(
            "\t\t\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */,\n",
            "\t\t\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */,\n"
            "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n",
            1,
        )
    return text


def add_ipserver_shared_swift_sources(text: str) -> str:
    # See add_app_shared_swift_sources: generated projects are patched in place.
    text = text.replace(
        'path = "../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift";',
        f'path = "{CORE_WEBSOCKET_PAYLOAD_CODEC_PATH}";',
    )
    # A previous first-pass template used the DeliveryFence *file* reference
    # as a Sources-phase entry. A PBXBuildPhase may contain PBXBuildFile
    # objects only; Xcode 26 reports this as ``PBXFileReference buildPhase``
    # while opening the project. Drop the stale row before restoring the
    # correctly typed build-file entry below.
    text = text.replace(
        "\t\t\t\t71C500000000000000000159 /* ObstacleBridgeDeliveryFenceRuntime.swift in Sources */,\n",
        "",
    )
    for build_id, file_id, name in IPSERVER_SHARED_SWIFT_SOURCES:
        text = insert_before(
            text,
            "/* End PBXBuildFile section */\n",
            f"\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n",
        )
        text = insert_before(
            text,
            "/* End PBXFileReference section */\n",
            f"\t\t{file_id} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = {name}; path = \"{shared_swift_source_path(name)}\"; sourceTree = SOURCE_ROOT; }};\n",
        )

    match = re.search(
        r"(?P<head>\t\t71C200000000000000000080 /\* Sources \*/ = \{\n"
        r"\t\t\tisa = PBXSourcesBuildPhase;\n"
        r"\t\t\tbuildActionMask = 2147483647;\n"
        r"\t\t\tfiles = \(\n)"
        r"(?P<body>.*?)"
        r"(?P<tail>\t\t\t\);\n"
        r"\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        r"\t\t\};)",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("IPServer Sources build phase block not found")

    body = match.group("body")
    for build_id, _, name in IPSERVER_SHARED_SWIFT_SOURCES:
        entry = f"\t\t\t\t{build_id} /* {name} in Sources */,\n"
        if entry not in body:
            body += entry

    text = text[:match.start()] + match.group("head") + body + match.group("tail") + text[match.end():]
    return text.replace(
        'path = "../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift";',
        f'path = "{CORE_WEBSOCKET_PAYLOAD_CODEC_PATH}";',
    )


def patch_python_build_script(text: str) -> str:
    cleanup_variants = (
        PYTHON_APP_STORE_CLEANUP_SCRIPT,
        PYTHON_APP_STORE_CLEANUP_SCRIPT.replace("\n", "\\n").replace('"', '\\"'),
    )
    text = text.replace(
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\\n\\n"
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\\n\\n",
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\\n\\n",
    )
    text = text.replace(
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\n\n"
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\n\n",
        "source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\n\n",
    )
    for malformed_cleanup in (
        MALFORMED_PYTHON_APP_STORE_CLEANUP_SCRIPT,
        MALFORMED_PYTHON_APP_STORE_CLEANUP_SCRIPT.replace("\n", "\\n").replace('"', '\\"'),
    ):
        text = text.replace(malformed_cleanup, "")
    identity_variants = (
        (
            'if [ -z \\"${EXPANDED_CODE_SIGN_IDENTITY:-}\\" ]; then\\n'
            '    export EXPANDED_CODE_SIGN_IDENTITY=-\\n'
            '    export EXPANDED_CODE_SIGN_IDENTITY_NAME=\\"Ad Hoc\\"\\n'
            'fi\\n\\n',
            'source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\\n\\n',
            'if [ \\"$EFFECTIVE_PLATFORM_NAME\\" = \\"-iphonesimulator\\" ]; then\\n',
        ),
        (
            'if [ -z "${EXPANDED_CODE_SIGN_IDENTITY:-}" ]; then\n'
            '    export EXPANDED_CODE_SIGN_IDENTITY=-\n'
            '    export EXPANDED_CODE_SIGN_IDENTITY_NAME="Ad Hoc"\n'
            'fi\n\n',
            'source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\n\n',
            'if [ "$EFFECTIVE_PLATFORM_NAME" = "-iphonesimulator" ]; then\n',
        ),
    )

    for identity, source_line, platform_check in identity_variants:
        if identity in text:
            break
        source_then_check = source_line + platform_check
        if source_then_check in text:
            text = text.replace(source_then_check, source_line + identity + platform_check, 1)
            break
        if platform_check in text:
            text = text.replace(platform_check, source_line + identity + platform_check, 1)
            break

    if 'name = "Process Python libraries";' not in text:
        return text
    if not any(cleanup in text for cleanup in cleanup_variants):
        install_python_variants = (
            "install_python Support/Python.xcframework app app_packages\n",
            "install_python Support/Python.xcframework app app_packages\\n",
        )
        for install_python in install_python_variants:
            if install_python in text:
                cleanup = (
                    PYTHON_APP_STORE_CLEANUP_SCRIPT.replace("\n", "\\n").replace('"', '\\"')
                    if "\\n" in install_python
                    else PYTHON_APP_STORE_CLEANUP_SCRIPT
                )
                text = text.replace(install_python, install_python + cleanup, 1)
                break
        else:
            raise ValueError("Process Python libraries install_python command not found")
    info_plist_variants = (
        PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT,
        PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT.replace("\n", "\\n").replace('"', '\\"'),
    )
    legacy_info_plist_variants = (
        PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT_LEGACY,
        PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT_LEGACY.replace("\n", "\\n").replace('"', '\\"'),
    )
    for legacy_info_plist_script in legacy_info_plist_variants:
        if legacy_info_plist_script in text:
            replacement = (
                PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT.replace("\n", "\\n").replace('"', '\\"')
                if "\\n" in legacy_info_plist_script
                else PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT
            )
            text = text.replace(legacy_info_plist_script, replacement, 1)
            break
    if not any(info_plist_script in text for info_plist_script in info_plist_variants):
        for cleanup in cleanup_variants:
            if cleanup in text:
                info_plist_script = (
                    PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT.replace("\n", "\\n").replace('"', '\\"')
                    if "\\n" in cleanup
                    else PYTHON_EXTENSION_FRAMEWORK_INFO_PLIST_SCRIPT
                )
                text = text.replace(cleanup, cleanup + info_plist_script, 1)
                break
        else:
            raise ValueError("Process Python libraries cleanup script not found")
    if not any(marker in text for marker in ('source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh', 'source $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\\n')):
        raise ValueError("Process Python libraries shell script not found")
    return text

def add_app_network_extension_framework(text: str) -> str:
    # A previous generated project put NetworkExtension in the app Sources
    # phase and retained Briefcase's duplicate framework row.  Frameworks are
    # linked only through the app Frameworks phase.
    text = re.sub(
        r'^\t\t71C400000000000000000002 /\* NetworkExtension\.framework in Sources \*/ = .*?;\n',
        "",
        text,
        flags=re.MULTILINE,
    )
    text = text.replace("\t\t\t\t71C400000000000000000002 /* NetworkExtension.framework in Sources */,\n", "")
    text = re.sub(
        r'^\t\t71C400000000000000000002 /\* NetworkExtension\.framework in App Frameworks \*/ = .*?;\n',
        "",
        text,
        flags=re.MULTILINE,
    )
    text = text.replace("\t\t\t\t71C400000000000000000002 /* NetworkExtension.framework in App Frameworks */,\n", "")
    text = re.sub(
        r'^\t\t91062982305E3B4A00240836 /\* NetworkExtension\.framework in Frameworks \*/ = .*?;\n',
        "",
        text,
        flags=re.MULTILINE,
    )
    text = text.replace("\t\t\t\t91062982305E3B4A00240836 /* NetworkExtension.framework in Frameworks */,\n", "")
    build_file = (
        "\t\t71C400000000000000000003 /* NetworkExtension.framework in App Frameworks */ = "
        "{isa = PBXBuildFile; fileRef = 71C200000000000000000030 /* NetworkExtension.framework */; };\n"
    )
    text = insert_before(text, "/* End PBXBuildFile section */\n", build_file)

    if "71C400000000000000000003 /* NetworkExtension.framework in App Frameworks */," in text:
        return text

    match = re.search(
        r"(\t\t[0-9A-F]{24} /\* ObstacleBridge \*/ = \{\n"
        r"\t\t\tisa = PBXNativeTarget;.*?"
        r"\t\t\tbuildPhases = \(\n"
        r"(?P<phases>.*?)"
        r"\t\t\t\);)",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("ObstacleBridge native target build phases not found")

    phases = match.group("phases")
    framework_phase_match = re.search(
        r"\t\t\t\t(?P<id>[0-9A-F]{24}) /\* Frameworks \*/,\n",
        phases,
    )
    if not framework_phase_match:
        raise ValueError("ObstacleBridge Frameworks build phase id not found")

    framework_phase_id = framework_phase_match.group("id")

    phase_pattern = (
        rf"(\t\t{framework_phase_id} /\* Frameworks \*/ = \{{\n"
        rf"\t\t\tisa = PBXFrameworksBuildPhase;\n"
        rf"\t\t\tbuildActionMask = 2147483647;\n"
        rf"\t\t\tfiles = \(\n)"
    )

    replacement = (
        r"\1"
        "\t\t\t\t71C400000000000000000003 /* NetworkExtension.framework in App Frameworks */,\n"
    )

    patched, count = re.subn(phase_pattern, replacement, text, count=1)
    if count != 1:
        raise ValueError("ObstacleBridge Frameworks build phase block not found")

    return patched


def add_core_crypto_package(text: str) -> str:
    package_id = "71C700000000000000000001"
    product_id = "71C700000000000000000002"
    product_build_files = {
        "ObstacleBridge": "71C700000000000000000003",
        "IPServer": "71C700000000000000000004",
    }
    # `Crypto` is a SwiftPM module dependency.  Adding it to a framework build
    # phase makes Xcode try to copy swift-crypto's internal resource bundle
    # (`swift-crypto_Crypto.bundle`), which does not exist for this product on
    # iOS.  Target package dependencies provide the import/module linkage.
    for target_name, build_file_id in product_build_files.items():
        text = re.sub(
            rf"^\t\t{build_file_id} /\* Crypto in {target_name} Frameworks \*/ = .*?;\n",
            "",
            text,
            flags=re.MULTILINE,
        )
        text = text.replace(
            f"\t\t\t\t{build_file_id} /* Crypto in {target_name} Frameworks */,\n",
            "",
        )
    if package_id not in text:
        text = insert_before(
            text,
            "/* End PBXProject section */\n",
            "/* Begin XCRemoteSwiftPackageReference section */\n"
            f"\t\t{package_id} /* XCRemoteSwiftPackageReference \\\"swift-crypto\\\" */ = {{\n"
            "\t\t\tisa = XCRemoteSwiftPackageReference;\n"
            "\t\t\trepositoryURL = \"https://github.com/apple/swift-crypto.git\";\n"
            "\t\t\trequirement = {\n"
            "\t\t\t\tkind = exactVersion;\n"
            "\t\t\t\tversion = 4.5.1;\n"
            "\t\t\t};\n"
            "\t\t};\n"
            "/* End XCRemoteSwiftPackageReference section */\n"
            "/* Begin XCSwiftPackageProductDependency section */\n"
            f"\t\t{product_id} /* Crypto */ = {{\n"
            "\t\t\tisa = XCSwiftPackageProductDependency;\n"
            f"\t\t\tpackage = {package_id} /* XCRemoteSwiftPackageReference \\\"swift-crypto\\\" */;\n"
            "\t\t\tproductName = Crypto;\n"
            "\t\t};\n"
            "/* End XCSwiftPackageProductDependency section */\n",
        )
    if "\t\t\tpackageReferences = (\n" not in text:
        project_anchor = "\t\t\tprojectDirPath = \"\";\n"
        if project_anchor not in text:
            raise ValueError("PBXProject projectDirPath anchor not found")
        text = text.replace(
            project_anchor,
            "\t\t\tpackageReferences = (\n"
            f"\t\t\t\t{package_id} /* XCRemoteSwiftPackageReference \\\"swift-crypto\\\" */,\n"
            "\t\t\t);\n"
            + project_anchor,
            1,
        )
    for target_name in ("ObstacleBridge", "IPServer"):
        target_pattern = (
            rf"(\t\t[0-9A-F]{{24}} /\* {target_name} \*/ = \{{\n"
            rf"\t\t\tisa = PBXNativeTarget;.*?\t\t\}};)"
        )
        target_match = re.search(target_pattern, text, flags=re.DOTALL)
        if not target_match:
            raise ValueError(f"{target_name} native target block not found")
        if product_id in target_match.group(1):
            continue
        # Briefcase template revisions may rearrange target fields.  The
        # complete target block was found above, so insert relative to its
        # own `name` field instead of re-matching a second broad PBX range.
        name_pattern = re.compile(rf"\t\t\tname = \"?{re.escape(target_name)}\"?;\n")
        # PBXNativeTarget may contain nested dictionaries in newer template
        # versions, so the minimal block matcher above can stop before the
        # target's name. Search forward from its unique target header instead.
        name_match = name_pattern.search(text, target_match.start(1))
        if not name_match:
            raise ValueError(f"{target_name} target name field not found")
        position = name_match.start()
        insertion = (
            "\t\t\tpackageProductDependencies = (\n"
            f"\t\t\t\t{product_id} /* Crypto */,\n"
            "\t\t\t);\n"
        )
        text = text[:position] + insertion + text[position:]

    return text


def patch_app_target(text: str) -> str:
    text = insert_before(
        text,
        "/* End PBXBuildFile section */\n",
        "\t\t71C300000000000000000001 /* ObstacleBridgeNativeCrypto.swift in Sources */ = {isa = PBXBuildFile; fileRef = 71C300000000000000000010 /* ObstacleBridgeNativeCrypto.swift */; };\n"
        "\t\t71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in IPServer Sources */ = {isa = PBXBuildFile; fileRef = 71C300000000000000000010 /* ObstacleBridgeNativeCrypto.swift */; };\n",
    )
    text = insert_before(
        text,
        "/* End PBXBuildFile section */\n",
        "\t\t71C400000000000000000001 /* ObstacleBridgeTunnelControl.swift in Sources */ = {isa = PBXBuildFile; fileRef = 71C400000000000000000010 /* ObstacleBridgeTunnelControl.swift */; };\n",
    )
    text = insert_before(
        text,
        "/* End PBXFileReference section */\n",
        "\t\t71C300000000000000000010 /* ObstacleBridgeNativeCrypto.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = ObstacleBridgeNativeCrypto.swift; path = \"../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeCrypto.swift\"; sourceTree = SOURCE_ROOT; };\n",
    )
    text = insert_before(
        text,
        "/* End PBXFileReference section */\n",
        "\t\t71C400000000000000000010 /* ObstacleBridgeTunnelControl.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = ObstacleBridgeTunnelControl.swift; path = \"../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgeTunnelControl.swift\"; sourceTree = SOURCE_ROOT; };\n",
    )
    text, count = re.subn(
        r"(\t\t\t\t609384A628B5B958005B2A5D /\* Process Python libraries \*/,\n"
        r"\t\t\t\t6060E7A12AF8BF4400C04AE0 /\* Embed Frameworks \*/,\n)"
        r"(?!\t\t\t\t71C200000000000000000010 /\* Embed (?:App|Foundation) Extensions \*/,\n)",
        r"\1\t\t\t\t71C200000000000000000010 /* Embed App Extensions */,\n",
        text,
        count=1,
    )
    if count != 1 and "71C200000000000000000010 /* Embed App Extensions */" not in text and "71C200000000000000000010 /* Embed Foundation Extensions */" not in text:
        raise ValueError("ObstacleBridge app target build phases block not found")
    text = replace_once(
        text,
        "\t\t\tdependencies = (\n\t\t\t);\n",
        "\t\t\tdependencies = (\n\t\t\t\t71C200000000000000000090 /* PBXTargetDependency */,\n\t\t\t);\n",
    )
    text = replace_once(
        text,
        "\t\t60796F0F19190F4100A9926B /* Debug */ = {\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {\n\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;\n\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;\n",
        "\t\t60796F0F19190F4100A9926B /* Debug */ = {\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {\n\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;\n\t\t\t\tCODE_SIGN_ENTITLEMENTS = \"../../../../native/ObstacleBridgeApp/ObstacleBridge.entitlements\";\n\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;\n\t\t\t\tSWIFT_VERSION = 5.0;\n",
    )
    text = replace_once(
        text,
        "\t\t60796F1019190F4100A9926B /* Release */ = {\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {\n\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;\n\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;\n",
        "\t\t60796F1019190F4100A9926B /* Release */ = {\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = {\n\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;\n\t\t\t\tCODE_SIGN_ENTITLEMENTS = \"../../../../native/ObstacleBridgeApp/ObstacleBridge.entitlements\";\n\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;\n\t\t\t\tSWIFT_VERSION = 5.0;\n",
    )
    text = remove_app_macos_host_runner_source(text)
    text = add_app_native_crypto_source(text)
    text = add_app_shared_swift_sources(text)
    text = add_app_generated_swift_source(text)
    text = insert_before(
        text,
        "/* End PBXGroup section */\n",
        "\t\t71C300000000000000000020 /* Shared Native */ = {\n"
        "\t\t\tisa = PBXGroup;\n"
        "\t\t\tchildren = (\n"
        "\t\t\t\t71C300000000000000000010 /* ObstacleBridgeNativeCrypto.swift */,\n"
        f"\t\t\t\t{APP_GENERATED_SWIFT_SOURCE[1]} /* {APP_GENERATED_SWIFT_SOURCE[2]} */,\n"
        "\t\t\t\t71C400000000000000000010 /* ObstacleBridgeTunnelControl.swift */,\n"
        "\t\t\t);\n"
        "\t\t\tname = \"Shared Native\";\n"
        "\t\t\tsourceTree = \"<group>\";\n"
        "\t\t};\n",
    )
    text = add_app_network_extension_framework(text)
    return text


def _ensure_configuration_setting(text: str, configuration_id: str, key: str, value: str) -> str:
    """Set one generated target build setting without depending on its order."""

    block_pattern = re.compile(
        rf"(\t\t{re.escape(configuration_id)} /\* (?:Debug|Release) \*/ = \{{\n"
        rf"\t\t\tisa = XCBuildConfiguration;\n"
        rf"\t\t\tbuildSettings = \{{\n)(.*?)(\t\t\t\}};)",
        re.DOTALL,
    )

    def replace_block(match: re.Match[str]) -> str:
        prefix, settings, suffix = match.groups()
        setting_pattern = re.compile(rf"^\t\t\t\t{re.escape(key)} = .*?;\n", re.MULTILINE)
        setting = f"\t\t\t\t{key} = {value};\n"
        if setting_pattern.search(settings):
            settings = setting_pattern.sub(setting, settings, count=1)
        else:
            settings += setting
        return prefix + settings + suffix

    patched, count = block_pattern.subn(replace_block, text, count=1)
    if count != 1:
        raise ValueError(f"Xcode build configuration {configuration_id} not found")
    return patched


def ensure_ios_bundle_versions(text: str) -> str:
    """Give both archive targets non-empty, matching manual-archive defaults."""

    configuration_ids = (
        "60796F0F19190F4100A9926B",  # ObstacleBridge Debug
        "60796F1019190F4100A9926B",  # ObstacleBridge Release
        "71C2000000000000000000A0",  # IPServer Debug
        "71C2000000000000000000A1",  # IPServer Release
    )
    for configuration_id in configuration_ids:
        text = _ensure_configuration_setting(
            text,
            configuration_id,
            "MARKETING_VERSION",
            IOS_DEFAULT_MARKETING_VERSION,
        )
        text = _ensure_configuration_setting(
            text,
            configuration_id,
            "CURRENT_PROJECT_VERSION",
            IOS_DEFAULT_BUILD_NUMBER,
        )
    return text


def ensure_ios_strict_concurrency(text: str) -> str:
    """Require complete Swift concurrency checking for both iOS targets."""

    configuration_ids = (
        "60796F0F19190F4100A9926B",  # ObstacleBridge Debug
        "60796F1019190F4100A9926B",  # ObstacleBridge Release
        "71C2000000000000000000A0",  # IPServer Debug
        "71C2000000000000000000A1",  # IPServer Release
    )
    for configuration_id in configuration_ids:
        text = _ensure_configuration_setting(
            text,
            configuration_id,
            "SWIFT_STRICT_CONCURRENCY",
            "complete",
        )
    return text


def enforce_ios_deployment_target(text: str) -> str:
    """Keep every generated iOS target within the supported iOS 15 baseline.

    The app target compiles the shared Swift crypto implementation as well as
    the packet-tunnel extension.  Briefcase's template currently emits iOS
    13.0 for the app and project configurations, which makes CryptoKit HKDF
    unavailable even though the product's supported deployment baseline is
    iOS 15.
    """
    return re.sub(
        r"(IPHONEOS_DEPLOYMENT_TARGET = )[0-9]+(?:\.[0-9]+)?;",
        r"\g<1>15.0;",
        text,
    )


def strip_legacy_ipserver_python_support(text: str) -> str:
    snippets = [
        "\t\t71C200000000000000000002 /* ObstacleBridgePythonBridge.m in Sources */ = {isa = PBXBuildFile; fileRef = 71C200000000000000000033 /* ObstacleBridgePythonBridge.m */; };\n",
        "\t\t71C200000000000000000005 /* Python.xcframework in Frameworks */ = {isa = PBXBuildFile; fileRef = 60813D352B02EBFC00EFB492 /* Python.xcframework */; };\n",
        "\t\t71C200000000000000000033 /* ObstacleBridgePythonBridge.m */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; name = ObstacleBridgePythonBridge.m; path = \"../../../../native/IPServer/ObstacleBridgePythonBridge.m\"; sourceTree = SOURCE_ROOT; };\n",
        "\t\t71C200000000000000000034 /* ObstacleBridgePythonBridge.h */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; name = ObstacleBridgePythonBridge.h; path = \"../../../../native/IPServer/ObstacleBridgePythonBridge.h\"; sourceTree = SOURCE_ROOT; };\n",
        "\t\t71C200000000000000000035 /* IPServer-Bridging-Header.h */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; name = \"IPServer-Bridging-Header.h\"; path = \"../../../../native/IPServer/IPServer-Bridging-Header.h\"; sourceTree = SOURCE_ROOT; };\n",
        "\t\t\t\t71C200000000000000000005 /* Python.xcframework in Frameworks */,\n",
        "\t\t\t\t71C200000000000000000002 /* ObstacleBridgePythonBridge.m in Sources */,\n",
        "\t\t\t\t71C200000000000000000033 /* ObstacleBridgePythonBridge.m */,\n",
        "\t\t\t\t71C200000000000000000034 /* ObstacleBridgePythonBridge.h */,\n",
        "\t\t\t\t71C200000000000000000035 /* IPServer-Bridging-Header.h */,\n",
        "\t\t\t\t71C2000000000000000000C0 /* Process Python libraries for IPServer */,\n",
        "\t\t\t\tHEADER_SEARCH_PATHS = \"\\\"$(BUILT_PRODUCTS_DIR)/Python.framework/Headers\\\"\";\n",
        "\t\t\t\tSWIFT_OBJC_BRIDGING_HEADER = \"../../../../native/IPServer/IPServer-Bridging-Header.h\";\n",
    ]
    for snippet in snippets:
        text = text.replace(snippet, "")
    text = re.sub(
        r"\t\t71C2000000000000000000C0 /\* Process Python libraries for IPServer \*/ = \{\n.*?\t\t\};\n",
        "",
        text,
        flags=re.DOTALL,
    )
    return text


def normalize_ipserver_target_build_phases(text: str) -> str:
    """Keep the extension target's phase references separate from file refs.

    Briefcase projects are patched in place.  A project produced by an older
    patcher can already contain the IPServer target with its product file
    reference in ``buildPhases``.  Xcode 26 rejects that graph while loading
    the project (``PBXFileReference buildPhase``) before it can compile the
    target.  Rebuild this small, fixed phase list on every patch pass rather
    than treating the presence of the target as proof that its graph is valid.
    """

    pattern = re.compile(
        r"(?P<head>\t\t71C200000000000000000060 /\* IPServer \*/ = \{\n"
        r"\t\t\tisa = PBXNativeTarget;\n"
        r"\t\t\tbuildConfigurationList = 71C2000000000000000000B0 /\* Build configuration list for PBXNativeTarget \"IPServer\" \*/;\n"
        r"\t\t\tbuildPhases = \(\n)"
        r".*?"
        r"(?P<tail>\t\t\t\);)",
        flags=re.DOTALL,
    )
    replacement = (
        r"\g<head>"
        "\t\t\t\t71C200000000000000000080 /* Sources */,\n"
        "\t\t\t\t71C200000000000000000040 /* Frameworks */,\n"
        "\t\t\t\t71C200000000000000000070 /* Resources */,\n"
        r"\g<tail>"
    )
    patched, count = pattern.subn(replacement, text, count=1)
    if count != 1:
        raise ValueError("IPServer native target build phases block not found")
    return patched


def patch_ipserver_target(text: str) -> str:
    text = strip_legacy_ipserver_python_support(text)
    text = text.replace("AppProxyProvider.swift", "PacketTunnelProvider.swift")
    text = text.replace("native/IPServer/AppProxyProvider.swift", "native/IPServer/PacketTunnelProvider.swift")
    text = text.replace("com.apple.networkextension.app-proxy", "com.apple.networkextension.packet-tunnel")
    text = text.replace("app-proxy-provider", "packet-tunnel-provider")
    text = text.replace("$(PRODUCT_MODULE_NAME).AppProxyProvider", "$(PRODUCT_MODULE_NAME).PacketTunnelProvider")

    text = insert_before(
        text,
        "/* End PBXBuildFile section */\n",
        "\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */ = {isa = PBXBuildFile; fileRef = 71C200000000000000000032 /* PacketTunnelProvider.swift */; };\n"
        "\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */ = {isa = PBXBuildFile; fileRef = 71C200000000000000000038 /* ObstacleBridgePacketFlowBridge.swift */; };\n"
        "\t\t71C200000000000000000003 /* Foundation.framework in Frameworks */ = {isa = PBXBuildFile; fileRef = 610000000000000000000900 /* Foundation.framework */; };\n"
        "\t\t71C200000000000000000004 /* NetworkExtension.framework in Frameworks */ = {isa = PBXBuildFile; fileRef = 71C200000000000000000030 /* NetworkExtension.framework */; };\n"
        "\t\t71C200000000000000000006 /* IPServer.appex in Embed App Extensions */ = {isa = PBXBuildFile; fileRef = 71C200000000000000000031 /* IPServer.appex */; settings = {ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };\n",
    )
    text = insert_before(
        text,
        "/* End PBXCopyFilesBuildPhase section */\n",
        "\t\t71C200000000000000000010 /* Embed App Extensions */ = {\n"
        "\t\t\tisa = PBXCopyFilesBuildPhase;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        "\t\t\tdstPath = \"\";\n"
        "\t\t\tdstSubfolderSpec = 13;\n"
        "\t\t\tfiles = (\n"
        "\t\t\t\t71C200000000000000000006 /* IPServer.appex in Embed App Extensions */,\n"
        "\t\t\t);\n"
        "\t\t\tname = \"Embed App Extensions\";\n"
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t};\n",
    )
    text = insert_before(
        text,
        "/* Begin PBXFileReference section */\n",
        "/* Begin PBXContainerItemProxy section */\n"
        "\t\t71C200000000000000000020 /* PBXContainerItemProxy */ = {\n"
        "\t\t\tisa = PBXContainerItemProxy;\n"
        "\t\t\tcontainerPortal = 60796EDA19190F4100A9926B /* Project object */;\n"
        "\t\t\tproxyType = 1;\n"
        "\t\t\tremoteGlobalIDString = 71C200000000000000000060;\n"
        "\t\t\tremoteInfo = IPServer;\n"
        "\t\t};\n"
        "/* End PBXContainerItemProxy section */\n\n",
    )
    text = insert_before(
        text,
        "/* End PBXFileReference section */\n",
        "\t\t71C200000000000000000030 /* NetworkExtension.framework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.framework; name = NetworkExtension.framework; path = System/Library/Frameworks/NetworkExtension.framework; sourceTree = SDKROOT; };\n"
        "\t\t71C200000000000000000031 /* IPServer.appex */ = {isa = PBXFileReference; explicitFileType = \"wrapper.app-extension\"; includeInIndex = 0; path = IPServer.appex; sourceTree = BUILT_PRODUCTS_DIR; };\n"
        "\t\t71C200000000000000000032 /* PacketTunnelProvider.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = PacketTunnelProvider.swift; path = \"GeneratedSources/IPServer/PacketTunnelProvider.swift\"; sourceTree = SOURCE_ROOT; };\n"
        "\t\t71C200000000000000000036 /* Info.plist */ = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; name = Info.plist; path = \"../../../../native/IPServer/Info.plist\"; sourceTree = SOURCE_ROOT; };\n"
        "\t\t71C200000000000000000037 /* IPServer.entitlements */ = {isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; name = IPServer.entitlements; path = \"../../../../native/IPServer/IPServer.entitlements\"; sourceTree = SOURCE_ROOT; };\n"
        "\t\t71C200000000000000000038 /* ObstacleBridgePacketFlowBridge.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; name = ObstacleBridgePacketFlowBridge.swift; path = \"../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift\"; sourceTree = SOURCE_ROOT; };\n",
    )
    if "\t\t71C200000000000000000040 /* Frameworks */ = {\n" not in text:
        text = insert_before(
            text,
            "/* End PBXFrameworksBuildPhase section */\n",
            "\t\t71C200000000000000000040 /* Frameworks */ = {\n"
            "\t\t\tisa = PBXFrameworksBuildPhase;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            "\t\t\t\t71C200000000000000000003 /* Foundation.framework in Frameworks */,\n"
            "\t\t\t\t71C200000000000000000004 /* NetworkExtension.framework in Frameworks */,\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t};\n",
        )
    if "71C200000000000000000050 /* IPServer Extension */" not in text:
        text = replace_once(
            text,
            "\t\t60796ED919190F4100A9926B = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t60A04BC228B35E9F00DAA9E5 /* Support */,\n\t\t\t\t60796EEB19190F4100A9926B /* ObstacleBridge */,\n\t\t\t\t60796EE419190F4100A9926B /* Frameworks */,\n\t\t\t\t60796EE319190F4100A9926B /* Products */,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
            "\t\t60796ED919190F4100A9926B = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t60A04BC228B35E9F00DAA9E5 /* Support */,\n\t\t\t\t60796EEB19190F4100A9926B /* ObstacleBridge */,\n\t\t\t\t71C200000000000000000050 /* IPServer Extension */,\n\t\t\t\t60796EE419190F4100A9926B /* Frameworks */,\n\t\t\t\t60796EE319190F4100A9926B /* Products */,\n\t\t\t);\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
        )
    # The file reference above is inserted before this group is patched, so
    # test the Products group's child entry instead of the reference itself.
    # Otherwise a freshly generated project has an extension target whose
    # product is not part of the project graph; recent Xcode versions can
    # subsequently mis-resolve the target's build-phase objects.
    if "\t\t\t\t71C200000000000000000031 /* IPServer.appex */,\n" not in text:
        text = replace_once(
            text,
            "\t\t60796EE319190F4100A9926B /* Products */ = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t610000000000000000100400 /* ObstacleBridge.app */,\n\t\t\t);\n\t\t\tname = Products;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
            "\t\t60796EE319190F4100A9926B /* Products */ = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t610000000000000000100400 /* ObstacleBridge.app */,\n\t\t\t\t71C200000000000000000031 /* IPServer.appex */,\n\t\t\t);\n\t\t\tname = Products;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
        )
    # As above, the framework file reference already exists at this point.
    # Check whether it has actually been added to the Frameworks group.
    if "\t\t\t\t71C200000000000000000030 /* NetworkExtension.framework */,\n" not in text:
        text = replace_once(
            text,
            "\t\t60796EE419190F4100A9926B /* Frameworks */ = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t610000000000000000000800 /* CoreGraphics.framework */,\n\t\t\t\t610000000000000000000900 /* Foundation.framework */,\n\t\t\t\t610000000000000000000A00 /* UIKit.framework */,\n\t\t\t\t60C0057828F7DB9A008B9E84 /* WebKit.framework */,\n\t\t\t);\n\t\t\tname = Frameworks;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
            "\t\t60796EE419190F4100A9926B /* Frameworks */ = {\n\t\t\tisa = PBXGroup;\n\t\t\tchildren = (\n\t\t\t\t610000000000000000000800 /* CoreGraphics.framework */,\n\t\t\t\t610000000000000000000900 /* Foundation.framework */,\n\t\t\t\t71C200000000000000000030 /* NetworkExtension.framework */,\n\t\t\t\t610000000000000000000A00 /* UIKit.framework */,\n\t\t\t\t60C0057828F7DB9A008B9E84 /* WebKit.framework */,\n\t\t\t);\n\t\t\tname = Frameworks;\n\t\t\tsourceTree = \"<group>\";\n\t\t};\n",
        )
    text = insert_before(
        text,
        "/* End PBXGroup section */\n",
        "\t\t71C200000000000000000050 /* IPServer Extension */ = {\n"
        "\t\t\tisa = PBXGroup;\n"
        "\t\t\tchildren = (\n"
        "\t\t\t\t71C200000000000000000032 /* PacketTunnelProvider.swift */,\n"
        "\t\t\t\t71C200000000000000000038 /* ObstacleBridgePacketFlowBridge.swift */,\n"
        "\t\t\t\t71C200000000000000000036 /* Info.plist */,\n"
        "\t\t\t\t71C200000000000000000037 /* IPServer.entitlements */,\n"
        "\t\t\t);\n"
        "\t\t\tname = \"IPServer Extension\";\n"
        "\t\t\tsourceTree = \"<group>\";\n"
        "\t\t};\n",
    )
    if "71C200000000000000000060 /* IPServer */ = {" not in text:
        text = insert_before(
            text,
            "/* End PBXNativeTarget section */\n",
            "\t\t71C200000000000000000060 /* IPServer */ = {\n"
        "\t\t\tisa = PBXNativeTarget;\n"
        "\t\t\tbuildConfigurationList = 71C2000000000000000000B0 /* Build configuration list for PBXNativeTarget \"IPServer\" */;\n"
        "\t\t\tbuildPhases = (\n"
        "\t\t\t\t71C200000000000000000080 /* Sources */,\n"
        "\t\t\t\t71C200000000000000000040 /* Frameworks */,\n"
        "\t\t\t\t71C200000000000000000070 /* Resources */,\n"
        "\t\t\t);\n"
        "\t\t\tbuildRules = (\n"
        "\t\t\t);\n"
        "\t\t\tdependencies = (\n"
        "\t\t\t);\n"
        "\t\t\tname = IPServer;\n"
        "\t\t\tproductName = IPServer;\n"
        "\t\t\tproductReference = 71C200000000000000000031 /* IPServer.appex */;\n"
        "\t\t\tproductType = \"com.apple.product-type.app-extension\";\n"
            "\t\t};\n",
        )
    text = replace_once(
        text,
        "\t\t\tprojectDirPath = \"\";\n\t\t\tprojectRoot = \"\";\n\t\t\ttargets = (\n\t\t\t\t60796EE119190F4100A9926B /* ObstacleBridge */,\n\t\t\t);\n",
        "\t\t\tprojectDirPath = \"\";\n\t\t\tprojectRoot = \"\";\n\t\t\ttargets = (\n\t\t\t\t60796EE119190F4100A9926B /* ObstacleBridge */,\n\t\t\t\t71C200000000000000000060 /* IPServer */,\n\t\t\t);\n",
    )
    text = insert_before(
        text,
        "/* End PBXResourcesBuildPhase section */\n",
        "\t\t71C200000000000000000070 /* Resources */ = {\n"
        "\t\t\tisa = PBXResourcesBuildPhase;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        "\t\t\tfiles = (\n"
        "\t\t\t);\n"
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t};\n",
    )
    if "71C200000000000000000080 /* Sources */ = {" in text:
        text = add_ipserver_native_crypto_source(text)
        text = add_ipserver_packet_flow_bridge_source(text)
    else:
        text = insert_before(
            text,
            "/* End PBXSourcesBuildPhase section */\n",
            "\t\t71C200000000000000000080 /* Sources */ = {\n"
            "\t\t\tisa = PBXSourcesBuildPhase;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            "\t\t\t\t71C200000000000000000001 /* PacketTunnelProvider.swift in Sources */,\n"
            "\t\t\t\t71C200000000000000000007 /* ObstacleBridgePacketFlowBridge.swift in Sources */,\n"
            "\t\t\t\t71C300000000000000000002 /* ObstacleBridgeNativeCrypto.swift in IPServer Sources */,\n"
            "\t\t\t\t71C500000000000000000001 /* ObstacleBridgeAdminAPI.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000002 /* ObstacleBridgeChannelMuxCodec.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000003 /* ObstacleBridgeSecureLinkPskCodec.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000004 /* ObstacleBridgeSecureLinkPskRuntime.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000005 /* ObstacleBridgeSecureLinkPskTransportAdapter.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000006 /* ObstacleBridgeOverlayLayerTransportAdapter.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000059 /* ObstacleBridgeDeliveryFenceRuntime.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000007 /* ObstacleBridgeRuntimeConfig.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000008 /* ObstacleBridgeChannelMuxTunRuntime.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000009 /* ObstacleBridgeUdpOverlayCodec.swift in Sources */,\n"
            "\t\t\t\t71C50000000000000000000B /* ObstacleBridgeUdpOverlayPeerRuntime.swift in Sources */,\n"
            "\t\t\t\t71C50000000000000000000C /* ObstacleBridgeChannelMuxTcpRuntime.swift in Sources */,\n"
            "\t\t\t\t71C50000000000000000000D /* ObstacleBridgeChannelMuxTCPTransportOwner.swift in Sources */,\n"
            "\t\t\t\t71C50000000000000000000E /* ObstacleBridgeCompressLayerRuntime.swift in Sources */,\n"
            "\t\t\t\t71C50000000000000000000F /* ObstacleBridgeOverlayStackPlanner.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000010 /* ObstacleBridgePacketTunnelConfiguration.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000011 /* ObstacleBridgeWebSocketPayloadCodec.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000012 /* ObstacleBridgeWebSocketOverlayRuntime.swift in Sources */,\n"
            "\t\t\t\t71C500000000000000000013 /* ObstacleBridgeTcpOverlayRuntime.swift in Sources */,\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t};\n",
        )
    text = add_ipserver_shared_swift_sources(text)
    text = add_ipserver_generated_swift_source(text)
    text = insert_before(
        text,
        "/* Begin PBXVariantGroup section */\n",
        "/* Begin PBXTargetDependency section */\n"
        "\t\t71C200000000000000000090 /* PBXTargetDependency */ = {\n"
        "\t\t\tisa = PBXTargetDependency;\n"
        "\t\t\ttarget = 71C200000000000000000060 /* IPServer */;\n"
        "\t\t\ttargetProxy = 71C200000000000000000020 /* PBXContainerItemProxy */;\n"
        "\t\t};\n"
        "/* End PBXTargetDependency section */\n\n",
    )
    text = insert_before(
        text,
        "/* End XCBuildConfiguration section */\n",
        "\t\t71C2000000000000000000A0 /* Debug */ = {\n"
        "\t\t\tisa = XCBuildConfiguration;\n"
        "\t\t\tbuildSettings = {\n"
        "\t\t\t\tAPPLICATION_EXTENSION_API_ONLY = YES;\n"
        "\t\t\t\tCODE_SIGN_ENTITLEMENTS = \"../../../../native/IPServer/IPServer.entitlements\";\n"
        "\t\t\t\tCODE_SIGN_STYLE = Automatic;\n"
        "\t\t\t\tCURRENT_PROJECT_VERSION = 1;\n"
        "\t\t\t\tDEVELOPMENT_TEAM = 99WZ498FCV;\n"
        "\t\t\t\tGENERATE_INFOPLIST_FILE = NO;\n"
        "\t\t\t\tINFOPLIST_FILE = \"../../../../native/IPServer/Info.plist\";\n"
        "\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 15.0;\n"
        "\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (\n"
        "\t\t\t\t\t\"$(inherited)\",\n"
        "\t\t\t\t\t\"@executable_path/Frameworks\",\n"
        "\t\t\t\t\t\"@executable_path/../../Frameworks\",\n"
        "\t\t\t\t);\n"
        "\t\t\t\tMARKETING_VERSION = 0.1.0;\n"
        "\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = \"com.obstaclebridge.obstacle-bridge-ios.IPServer\";\n"
        "\t\t\t\tPRODUCT_NAME = \"$(TARGET_NAME)\";\n"
        "\t\t\t\tSKIP_INSTALL = YES;\n"
        "\t\t\t\tSWIFT_STRICT_CONCURRENCY = complete;\n"
        "\t\t\t\tSWIFT_VERSION = 5.0;\n"
        "\t\t\t\tTARGETED_DEVICE_FAMILY = \"1,2\";\n"
        "\t\t\t\tWRAPPER_EXTENSION = appex;\n"
        "\t\t\t};\n"
        "\t\t\tname = Debug;\n"
        "\t\t};\n"
        "\t\t71C2000000000000000000A1 /* Release */ = {\n"
        "\t\t\tisa = XCBuildConfiguration;\n"
        "\t\t\tbuildSettings = {\n"
        "\t\t\t\tAPPLICATION_EXTENSION_API_ONLY = YES;\n"
        "\t\t\t\tCODE_SIGN_ENTITLEMENTS = \"../../../../native/IPServer/IPServer.entitlements\";\n"
        "\t\t\t\tCODE_SIGN_STYLE = Automatic;\n"
        "\t\t\t\tCURRENT_PROJECT_VERSION = 1;\n"
        "\t\t\t\tDEVELOPMENT_TEAM = 99WZ498FCV;\n"
        "\t\t\t\tGENERATE_INFOPLIST_FILE = NO;\n"
        "\t\t\t\tINFOPLIST_FILE = \"../../../../native/IPServer/Info.plist\";\n"
        "\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 15.0;\n"
        "\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (\n"
        "\t\t\t\t\t\"$(inherited)\",\n"
        "\t\t\t\t\t\"@executable_path/Frameworks\",\n"
        "\t\t\t\t\t\"@executable_path/../../Frameworks\",\n"
        "\t\t\t\t);\n"
        "\t\t\t\tMARKETING_VERSION = 0.1.0;\n"
        "\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = \"com.obstaclebridge.obstacle-bridge-ios.IPServer\";\n"
        "\t\t\t\tPRODUCT_NAME = \"$(TARGET_NAME)\";\n"
        "\t\t\t\tSKIP_INSTALL = YES;\n"
        "\t\t\t\tSWIFT_STRICT_CONCURRENCY = complete;\n"
        "\t\t\t\tSWIFT_VERSION = 5.0;\n"
        "\t\t\t\tTARGETED_DEVICE_FAMILY = \"1,2\";\n"
        "\t\t\t\tWRAPPER_EXTENSION = appex;\n"
        "\t\t\t};\n"
        "\t\t\tname = Release;\n"
        "\t\t};\n",
    )
    text = insert_before(
        text,
        "/* End XCConfigurationList section */\n",
        "\t\t71C2000000000000000000B0 /* Build configuration list for PBXNativeTarget \"IPServer\" */ = {\n"
        "\t\t\tisa = XCConfigurationList;\n"
        "\t\t\tbuildConfigurations = (\n"
        "\t\t\t\t71C2000000000000000000A0 /* Debug */,\n"
        "\t\t\t\t71C2000000000000000000A1 /* Release */,\n"
        "\t\t\t);\n"
        "\t\t\tdefaultConfigurationIsVisible = 0;\n"
        "\t\t\tdefaultConfigurationName = Release;\n"
        "\t\t};\n",
    )
    return normalize_ipserver_target_build_phases(text)


def patch_pbxproj_text(text: str) -> str:
    # Diagnostic builds may inject these flags manually. They must never
    # persist into the normal generated project because they bypass Python
    # startup or WebAdmin startup inside the Network Extension.
    text = text.replace('../../../../native/ObstacleBridgeApp/ObstacleBridgeTunnelControl.swift', '../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgeTunnelControl.swift')
    text = text.replace('../../../../native/ObstacleBridgeApp/ObstacleBridgeHostRunner.swift', '../../../../../swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunner.swift')
    text = text.replace('../../../../native/IPServer/ObstacleBridgePacketFlowBridge.swift', '../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift')
    # Remove every reference left by the temporary memory-counter experiment
    # and its later RuntimeHealth successor. Generated projects are patched in
    # place, so removing a source from the repository alone would otherwise
    # leave Xcode with a missing build input.
    text = re.sub(r'^.*ObstacleBridgeBufferCounters\.swift.*\n', '', text, flags=re.MULTILINE)
    text = re.sub(r'^.*ObstacleBridgeRuntimeHealth\.swift.*\n', '', text, flags=re.MULTILINE)
    # Projects generated before the source-root move use four parent
    # traversals; an earlier migration could also leave six-level paths.
    # Match the path prefix itself (rather than a substring), so
    # already-correct five-level paths remain stable on later patch runs.
    text = re.sub(
        r'(?<!\.\./)(?:\.\./){6}swift/Sources/',
        '../../../../../swift/Sources/',
        text,
    )
    text = re.sub(
        r'(?<!\.\./)(?:\.\./){4}swift/Sources/',
        '../../../../../swift/Sources/',
        text,
    )
    text = text.replace(
        '../../../../native/ObstacleBridgeShared/',
        '../../../../../swift/Sources/ObstacleBridgeAppleShared/',
    )
    text = re.sub(r'\n\t+\t*OTHER_SWIFT_FLAGS = "-D OB_IPSERVER_(?:SWIFT_SMOKE|PYTHON_PROBE)";', "", text)
    text = patch_python_build_script(text)
    text = patch_app_target(text)
    text = patch_ipserver_target(text)
    text = ensure_ios_bundle_versions(text)
    text = ensure_ios_strict_concurrency(text)
    text = add_core_crypto_package(text)
    text = enforce_ios_deployment_target(text)
    return text


def ensure_generated_packet_tunnel_provider(pbxproj_path: Path) -> Path:
    xcode_root = pbxproj_path.resolve().parent.parent
    generated_path = xcode_root / GENERATED_PACKET_TUNNEL_PROVIDER_RELATIVE
    generated_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO_PACKET_TUNNEL_PROVIDER, generated_path)
    return generated_path


def ensure_generated_app_build_stamp(pbxproj_path: Path) -> Path:
    xcode_root = pbxproj_path.resolve().parent.parent
    generated_path = (xcode_root / GENERATED_APP_BUILD_STAMP_RELATIVE).resolve()
    generated_path.parent.mkdir(parents=True, exist_ok=True)
    if not generated_path.exists():
        generated_path.write_text(
            "import Foundation\n\nenum ObstacleBridgeGeneratedBuildStamp {\n    static let providerBuildTimestampUTC = \"unknown\"\n    static let providerBuildCommit = \"unknown\"\n    static let providerBuildDirty = false\n    static let providerBuildDiffSHA = \"\"\n}\n",
            encoding="utf-8",
        )
    return generated_path


def patch_pbxproj_file(path: Path) -> bool:
    ensure_generated_packet_tunnel_provider(path)
    ensure_generated_app_build_stamp(path)
    original = path.read_text(encoding="utf-8")
    patched = patch_pbxproj_text(original)
    if patched == original:
        return False
    path.write_text(patched, encoding="utf-8")
    return True


def patch_python_build_utility(pbxproj_path: Path) -> bool:
    """Give generated CPython module frameworks App Store-valid bundle IDs."""
    utility_path = pbxproj_path.parent.parent / "Support" / "Python.xcframework" / "build" / "utils.sh"
    if not utility_path.is_file():
        raise ValueError(f"Python build utility is missing: {utility_path}")
    original = utility_path.read_text(encoding="utf-8")
    if PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE in original:
        return False
    if PYTHON_UTILS_PREVIOUS_APP_STORE_BUNDLE_ID_LINE in original:
        utility_path.write_text(
            original.replace(
                PYTHON_UTILS_PREVIOUS_APP_STORE_BUNDLE_ID_LINE,
                PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE,
                1,
            ),
            encoding="utf-8",
        )
        return True
    if PYTHON_UTILS_BUNDLE_ID_LINE not in original:
        raise ValueError("Python build utility bundle-ID construction not found")
    utility_path.write_text(
        original.replace(PYTHON_UTILS_BUNDLE_ID_LINE, PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE, 1),
        encoding="utf-8",
    )
    return True


def patch_python_dylib_info_template(pbxproj_path: Path) -> bool:
    """Mark generated CPython extension bundles as frameworks, not apps."""
    template_path = pbxproj_path.parent.parent / PYTHON_DYLIB_INFO_TEMPLATE
    if not template_path.is_file():
        raise ValueError(f"Python dynamic-library plist template is missing: {template_path}")
    original = template_path.read_text(encoding="utf-8")
    application_package_type = "<key>CFBundlePackageType</key>\n\t<string>APPL</string>"
    framework_package_type = "<key>CFBundlePackageType</key>\n\t<string>FMWK</string>"
    if framework_package_type in original:
        return False
    if application_package_type not in original:
        raise ValueError("Python dynamic-library plist package type not found")
    template_path.write_text(
        original.replace(application_package_type, framework_package_type, 1),
        encoding="utf-8",
    )
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pbxproj", nargs="?", type=Path, default=DEFAULT_PROJECT)
    args = parser.parse_args()
    path = args.pbxproj.resolve()
    if not path.is_file():
        raise SystemExit(f"Xcode project file not found: {path}")
    changed = patch_pbxproj_file(path)
    utils_changed = patch_python_build_utility(path)
    dylib_template_changed = patch_python_dylib_info_template(path)
    print(f"{'patched' if changed or utils_changed or dylib_template_changed else 'already configured'}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
