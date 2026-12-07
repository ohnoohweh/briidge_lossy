from __future__ import annotations

import sys
from pathlib import Path
import re
import shutil


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ios" / "scripts"))

import patch_ios_xcode_project as patcher
from patch_ios_xcode_project import patch_pbxproj_file, patch_pbxproj_text


BASELINE_PROJECT = """// !$*UTF8*$!
{
/* Begin PBXBuildFile section */
\t\t60C0057928F7DB9A008B9E84 /* WebKit.framework in Frameworks */ = {isa = PBXBuildFile; fileRef = 60C0057828F7DB9A008B9E84 /* WebKit.framework */; };
/* End PBXBuildFile section */

/* Begin PBXCopyFilesBuildPhase section */
\t\t6060E7A12AF8BF4400C04AE0 /* Embed Frameworks */ = {
\t\t\tisa = PBXCopyFilesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tdstPath = "";
\t\t\tdstSubfolderSpec = 10;
\t\t\tfiles = (
\t\t\t\t60813D382B02EED200EFB492 /* Python.xcframework in Embed Frameworks */,
\t\t\t);
\t\t\tname = "Embed Frameworks";
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFileReference section */
\t\t610000000000000000100900 /* Launch Screen.storyboard */ = {isa = PBXFileReference; lastKnownFileType = file.storyboard; path = "Launch Screen.storyboard"; sourceTree = "<group>"; };
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
\t\t60796EDF19190F4100A9926B /* Frameworks */ = {
\t\t\tisa = PBXFrameworksBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\t600000000000000000000800 /* CoreGraphics.framework in Frameworks */,
\t\t\t\t600000000000000000000900 /* Foundation.framework in Frameworks */,
\t\t\t\t60813D372B02EED200EFB492 /* Python.xcframework in Frameworks */,
\t\t\t\t600000000000000000000A00 /* UIKit.framework in Frameworks */,
\t\t\t\t60C0057928F7DB9A008B9E84 /* WebKit.framework in Frameworks */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
\t\t60796ED919190F4100A9926B = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t60A04BC228B35E9F00DAA9E5 /* Support */,
\t\t\t\t60796EEB19190F4100A9926B /* ObstacleBridge */,
\t\t\t\t60796EE419190F4100A9926B /* Frameworks */,
\t\t\t\t60796EE319190F4100A9926B /* Products */,
\t\t\t);
\t\t\tsourceTree = "<group>";
\t\t};
\t\t60796EE319190F4100A9926B /* Products */ = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t610000000000000000100400 /* ObstacleBridge.app */,
\t\t\t);
\t\t\tname = Products;
\t\t\tsourceTree = "<group>";
\t\t};
\t\t60796EE419190F4100A9926B /* Frameworks */ = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t610000000000000000000800 /* CoreGraphics.framework */,
\t\t\t\t610000000000000000000900 /* Foundation.framework */,
\t\t\t\t610000000000000000000A00 /* UIKit.framework */,
\t\t\t\t60C0057828F7DB9A008B9E84 /* WebKit.framework */,
\t\t\t);
\t\t\tname = Frameworks;
\t\t\tsourceTree = "<group>";
\t\t};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
\t\t60796EE119190F4100A9926B /* ObstacleBridge */ = {
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = 60796F0E19190F4100A9926B /* Build configuration list for PBXNativeTarget "ObstacleBridge" */;
\t\t\tbuildPhases = (
\t\t\t\t60796EDE19190F4100A9926B /* Sources */,
\t\t\t\t60796EDF19190F4100A9926B /* Frameworks */,
\t\t\t\t60796EE019190F4100A9926B /* Resources */,
\t\t\t\t609384A628B5B958005B2A5D /* Process Python libraries */,
\t\t\t\t6060E7A12AF8BF4400C04AE0 /* Embed Frameworks */,
\t\t\t);
\t\t\tbuildRules = (
\t\t\t);
\t\t\tdependencies = (
\t\t\t);
\t\t\tname = ObstacleBridge;
\t\t\tproductName = obstacle_bridge_ios;
\t\t\tproductReference = 610000000000000000100400 /* ObstacleBridge.app */;
\t\t\tproductType = "com.apple.product-type.application";
\t\t};
/* End PBXNativeTarget section */

/* Begin PBXShellScriptBuildPhase section */
\t\t609384A628B5B958005B2A5D /* Process Python libraries */ = {
\t\t\tisa = PBXShellScriptBuildPhase;
\t\t\talwaysOutOfDate = 1;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t);
\t\t\tinputFileListPaths = (
\t\t\t);
\t\t\tinputPaths = (
\t\t\t);
\t\t\tname = "Process Python libraries";
\t\t\toutputFileListPaths = (
\t\t\t);
\t\t\toutputPaths = (
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t\tshellPath = /bin/sh;
\t\t\tshellScript = "set -e\nsource $PROJECT_DIR/Support/Python.xcframework/build/utils.sh\n\nif [ \"$EFFECTIVE_PLATFORM_NAME\" = \"-iphonesimulator\" ]; then\n    echo \"Installing app packages for iOS Simulator\"\n    PACKAGES_PATH=\"app_packages.iphonesimulator\"\nelse\n    echo \"Installing app packages for iOS Device\"\n    PACKAGES_PATH=\"app_packages.iphoneos\"\nfi\nrsync -au --delete \"$PROJECT_DIR/ObstacleBridge/$PACKAGES_PATH/\" \"$CODESIGNING_FOLDER_PATH/app_packages\"\n\ninstall_python Support/Python.xcframework app app_packages\n";
\t\t\tshowEnvVarsInLog = 0;
\t\t};
/* End PBXShellScriptBuildPhase section */

/* Begin PBXProject section */
\t\t60796EDA19190F4100A9926B /* Project object */ = {
\t\t\tisa = PBXProject;
\t\t\tprojectDirPath = "";
\t\t\tprojectRoot = "";
\t\t\ttargets = (
\t\t\t\t60796EE119190F4100A9926B /* ObstacleBridge */,
\t\t\t);
\t\t};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
\t\t60796EE019190F4100A9926B /* Resources */ = {
\t\t\tisa = PBXResourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
\t\t60796EDE19190F4100A9926B /* Sources */ = {
\t\t\tisa = PBXSourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXSourcesBuildPhase section */

/* Begin PBXVariantGroup section */
/* End PBXVariantGroup section */

/* Begin XCBuildConfiguration section */
\t\t60796F0F19190F4100A9926B /* Debug */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;
\t\t\t\tDEVELOPMENT_TEAM = 99WZ498FCV;
\t\t\t};
\t\t\tname = Debug;
\t\t};
\t\t60796F1019190F4100A9926B /* Release */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tCLANG_WARN_QUOTED_INCLUDE_IN_FRAMEWORK_HEADER = NO;
\t\t\t\tDEVELOPMENT_TEAM = 99WZ498FCV;
\t\t\t};
\t\t\tname = Release;
\t\t};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
\t\t60796F0E19190F4100A9926B /* Build configuration list for PBXNativeTarget "ObstacleBridge" */ = {
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\t60796F0F19190F4100A9926B /* Debug */,
\t\t\t\t60796F1019190F4100A9926B /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t};
/* End XCConfigurationList section */
}
"""


def assert_native_target_build_phases_are_build_phases(project: str) -> None:
    """Reject project graphs that make Xcode dispatch buildPhase to a file."""

    object_types = {
        match.group("id"): match.group("type")
        for match in re.finditer(
            r"^\t\t(?P<id>[0-9A-F]{24}) /\*.*?\*/ = \{\s*isa = "
            r"(?P<type>\w+);",
            project,
            flags=re.MULTILINE,
        )
    }
    target_blocks = re.finditer(
        r"^\t\t[0-9A-F]{24} /\*.*?\*/ = \{\n\t\t\tisa = PBXNativeTarget;"
        r".*?\t\t\tbuildPhases = \(\n(?P<phases>.*?)\t\t\t\);",
        project,
        flags=re.DOTALL | re.MULTILINE,
    )
    for target in target_blocks:
        phase_ids = re.findall(r"([0-9A-F]{24}) /\*", target.group("phases"))
        assert phase_ids
        assert all(object_types[phase_id].endswith("BuildPhase") for phase_id in phase_ids)

    phase_blocks = re.finditer(
        r"^\t\t[0-9A-F]{24} /\*.*?\*/ = \{\n"
        r"\t\t\tisa = PBX\w*BuildPhase;.*?"
        r"\t\t\tfiles = \(\n(?P<files>.*?)\t\t\t\);",
        project,
        flags=re.DOTALL | re.MULTILINE,
    )
    for phase in phase_blocks:
        file_ids = re.findall(r"([0-9A-F]{24}) /\*", phase.group("files"))
        # The historical Briefcase fixture omits one unrelated build-file
        # definition. The regression we guard is a resolved PBXFileReference
        # being listed as a build-phase file, which makes Xcode send it the
        # PBXBuildFile-only ``buildPhase`` selector.
        assert all(object_types.get(file_id) != "PBXFileReference" for file_id in file_ids)


def test_patch_pbxproj_text_injects_extension_target() -> None:
    patched = patch_pbxproj_text(BASELINE_PROJECT)

    assert_native_target_build_phases_are_build_phases(patched)

    assert "IPServer.appex" in patched
    assert "\t\t\t\t71C200000000000000000031 /* IPServer.appex */,\n" in patched
    assert "\t\t\t\t71C200000000000000000030 /* NetworkExtension.framework */,\n" in patched
    assert "IPHONEOS_DEPLOYMENT_TARGET = 13.0;" not in patched
    assert patched.count("IPHONEOS_DEPLOYMENT_TARGET = 15.0;") == 2
    assert 'PBXNativeTarget "IPServer"' in patched
    assert "NetworkExtension.framework" in patched
    assert "NetworkExtension.framework in Sources" not in patched
    assert "71C400000000000000000003 /* NetworkExtension.framework in App Frameworks */" in patched
    assert "Embed App Extensions" in patched


def test_patch_pbxproj_text_repairs_stale_ipserver_file_reference_in_build_phases() -> None:
    patched = patch_pbxproj_text(BASELINE_PROJECT)
    stale = patched.replace(
        "\t\t\t\t71C200000000000000000080 /* Sources */,\n",
        "\t\t\t\t71C200000000000000000031 /* IPServer.appex */,\n",
        1,
    )

    repaired = patch_pbxproj_text(stale)

    assert_native_target_build_phases_are_build_phases(repaired)
    ipserver_target = re.search(
        r"71C200000000000000000060 /\* IPServer \*/ = \{.*?"
        r"buildPhases = \(\n(?P<phases>.*?)\t\t\t\);",
        repaired,
        flags=re.DOTALL,
    )
    assert ipserver_target is not None
    assert "71C200000000000000000031 /* IPServer.appex */" not in ipserver_target.group("phases")
    assert "71C500000000000000000159 /* ObstacleBridgeDeliveryFenceRuntime.swift in Sources */" not in repaired
    assert "71C500000000000000000059 /* ObstacleBridgeDeliveryFenceRuntime.swift in Sources */" in repaired
    assert "GeneratedSources/IPServer/PacketTunnelProvider.swift" in patched
    assert "native/IPServer/IPServer.entitlements" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeCrypto.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAuth.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigChallenge.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeManagedLogFile.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeNativeServiceSpec.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeProxyConnections.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeOverlayConnectionSupport.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayChannelCore.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeAppleOverlayChannelAdapter.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxUdpRuntime.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxTunRuntime.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperContract.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperClient.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunHelperXPCTransport.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunAdapter.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunPing.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunProbeDiagnosticsSupport.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunProbeAddressResolver.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAPI.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminWebSupport.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCompatibilityCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxEgressSequencer.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketPayloadCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgePacketModel.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeMetrics.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayFrameCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeBinaryCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxFrameCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompression.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeMyUDPCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkFrameCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift" not in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeRuntimeConfig.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayStackPlanner.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeUdpOverlayCodec.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeUdpOverlayTransportOwner.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTcpOverlayTransportOwner.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketOverlayTransportOwner.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeQuicOverlayRuntime.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeQuicOverlayTransportOwner.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebAdminServer.swift" in patched
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeProxyServer.swift" in patched
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOnboarding.swift" in patched
    assert "ObstacleBridgeNativeCrypto.swift in Sources" in patched
    assert "ObstacleBridgeNativeCrypto.swift in IPServer Sources" in patched
    assert 'repositoryURL = "https://github.com/apple/swift-crypto.git";' in patched
    assert "productName = Crypto;" in patched
    assert "packageProductDependencies = (" in patched
    assert "Crypto in ObstacleBridge Frameworks" not in patched
    assert "Crypto in IPServer Frameworks" not in patched
    assert "ObstacleBridgeUdpOverlaySessionCodec.swift" not in patched
    assert "ObstacleBridgeAdminAPI.swift in Sources" in patched
    assert "ObstacleBridgeAdminSecretRevealPolicy.swift in Sources" in patched
    assert "ObstacleBridgeChannelMuxCodec.swift in Sources" in patched
    assert "ObstacleBridgeChannelMuxCompatibilityCodec.swift in Sources" in patched
    assert "ObstacleBridgeRuntimeConfig.swift in Sources" in patched
    assert "ObstacleBridgeOverlayStackPlanner.swift in Sources" in patched
    assert "ObstacleBridgeWebAdminServer.swift in Sources" in patched
    assert "ObstacleBridgeWebSocketOverlayTransportOwner.swift in Sources" in patched
    assert "ObstacleBridgeQuicOverlayRuntime.swift in Sources" in patched
    assert "ObstacleBridgeQuicOverlayTransportOwner.swift in Sources" in patched
    assert "ObstacleBridgeProxyServer.swift in Sources" in patched
    assert "ObstacleBridgeOnboarding.swift in Sources" in patched
    assert "swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunner.swift" not in patched
    assert "../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift" in patched
    assert "../../../../../swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeCrypto.swift" in patched
    assert 'path = "../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift";' not in patched


def test_patch_pbxproj_text_accepts_quoted_generated_target_name() -> None:
    generated_style = BASELINE_PROJECT.replace(
        "\t\t\tname = ObstacleBridge;\n",
        "\t\t\tname = \"ObstacleBridge\";\n",
        1,
    )
    patched = patch_pbxproj_text(generated_style)

    assert "packageProductDependencies = (" in patched
    assert "71C700000000000000000002 /* Crypto */" in patched
    assert "build/generated/ObstacleBridgeGeneratedBuildStamp.swift" in patched
    assert "ObstacleBridgeHostRunner.swift in Sources" not in patched
    assert "ObstacleBridgeGeneratedBuildStamp.swift in Sources" in patched
    assert "ObstacleBridgeGeneratedBuildStamp.swift in IPServer Sources" in patched
    assert "CURRENT_PROJECT_VERSION = 1;" in patched
    assert "MARKETING_VERSION = 0.1.0;" in patched
    assert "ObstacleBridgeMacOSTunAdapter.swift in Sources" in patched
    assert "ObstacleBridgeTunHelperContract.swift in Sources" in patched
    assert "ObstacleBridgeTunHelperXPCTransport.swift in Sources" in patched
    assert "SWIFT_VERSION = 5.0;" in patched
    assert patched.count("SWIFT_STRICT_CONCURRENCY = complete;") == 4
    assert 'CODE_SIGN_ENTITLEMENTS = "../../../../native/ObstacleBridgeApp/ObstacleBridge.entitlements";' in patched
    assert 'export EXPANDED_CODE_SIGN_IDENTITY=-' in patched
    assert "PYTHON_STDLIB=" in patched
    assert "python/lib/python3.14" in patched
    assert "app_packages/bin" in patched
    assert "_testcapi _testclinic" in patched
    assert "_remote_debugging xxlimited" in patched
    assert "Ensure Python extension framework metadata and code-sign identifiers agree." in patched
    assert 'PYTHON_DYLIB_INFO_TEMPLATE="$PROJECT_DIR/Support/Python.xcframework/build/iOS-dylib-Info-template.plist"' in patched
    assert '--identifier "$framework_bundle_id"' in patched
    assert '--preserve-metadata=entitlements,flags' in patched
    assert '--preserve-metadata=identifier,entitlements,flags' not in patched
    assert "org.python.$(echo $FULL_MODULE_NAME" not in patched
    assert "Process Python libraries for IPServer" not in patched
    assert "ObstacleBridgePythonBridge.m" not in patched
    assert "IPServer-Bridging-Header.h" not in patched
    assert "ObstacleBridgeTunnel.appex" not in patched


def test_patch_pbxproj_text_is_idempotent() -> None:
    once = patch_pbxproj_text(BASELINE_PROJECT)
    twice = patch_pbxproj_text(once)

    assert once == twice


def test_patch_pbxproj_text_repairs_stale_six_level_swift_source_paths() -> None:
    stale = BASELINE_PROJECT.replace(
        "/* End PBXFileReference section */",
        '\t\tDEADBEEFDEADBEEFDEADBEEF /* ObstacleBridgePacketFlowBridge.swift */ = {isa = PBXFileReference; path = "../../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift"; sourceTree = SOURCE_ROOT; };\n/* End PBXFileReference section */',
    )

    patched = patch_pbxproj_text(stale)

    assert 'path = "../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift";' in patched
    assert 'path = "../../../../../../swift/Sources/ObstacleBridgeiOS/ObstacleBridgePacketFlowBridge.swift";' not in patched


def test_patch_pbxproj_text_removes_retired_runtime_health_source() -> None:
    stale = BASELINE_PROJECT.replace(
        "/* End PBXBuildFile section */",
        "\t\tDEADBEEFDEADBEEFDEADBEEF /* ObstacleBridgeRuntimeHealth.swift in Sources */ = {isa = PBXBuildFile; fileRef = DEADBEEFDEADBEEFDEADBEF0 /* ObstacleBridgeRuntimeHealth.swift */; };\n/* End PBXBuildFile section */",
    ).replace(
        "/* End PBXFileReference section */",
        "\t\tDEADBEEFDEADBEEFDEADBEF0 /* ObstacleBridgeRuntimeHealth.swift */ = {isa = PBXFileReference; path = ../../../../../swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeHealth.swift; sourceTree = SOURCE_ROOT; };\n/* End PBXFileReference section */",
    ).replace(
        "\t\t\tfiles = (\n\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t};\n/* End PBXSourcesBuildPhase section */",
        "\t\t\tfiles = (\n\t\t\t\tDEADBEEFDEADBEEFDEADBEEF /* ObstacleBridgeRuntimeHealth.swift in Sources */,\n\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t};\n/* End PBXSourcesBuildPhase section */",
    )

    patched = patch_pbxproj_text(stale)

    assert "ObstacleBridgeRuntimeHealth.swift" not in patched


def test_patch_pbxproj_text_gives_app_and_extension_matching_bundle_defaults() -> None:
    patched = patch_pbxproj_text(BASELINE_PROJECT)

    assert patched.count("MARKETING_VERSION = 0.1.0;") >= 4
    assert patched.count("CURRENT_PROJECT_VERSION = 1;") >= 4


def test_patch_pbxproj_file_generates_packet_tunnel_provider_copy(tmp_path, monkeypatch) -> None:
    project_root = tmp_path / "build" / "obstacle_bridge_ios" / "ios" / "xcode"
    xcodeproj = project_root / "ObstacleBridge.xcodeproj"
    xcodeproj.mkdir(parents=True)
    pbxproj = xcodeproj / "project.pbxproj"
    pbxproj.write_text(BASELINE_PROJECT, encoding="utf-8")

    source_provider = tmp_path / "repo" / "ios" / "native" / "IPServer" / "PacketTunnelProvider.swift"
    source_provider.parent.mkdir(parents=True)
    source_provider.write_text("// generated source fixture\n", encoding="utf-8")
    monkeypatch.setattr(patcher, "REPO_PACKET_TUNNEL_PROVIDER", source_provider)

    changed = patch_pbxproj_file(pbxproj)

    generated_provider = project_root / patcher.GENERATED_PACKET_TUNNEL_PROVIDER_RELATIVE
    generated_build_stamp = (project_root / patcher.GENERATED_APP_BUILD_STAMP_RELATIVE).resolve()
    assert changed is True
    assert generated_provider.read_text(encoding="utf-8") == source_provider.read_text(encoding="utf-8")
    build_stamp = generated_build_stamp.read_text(encoding="utf-8")
    assert 'static let providerBuildCommit = "unknown"' in build_stamp
    assert "static let providerBuildDirty = false" in build_stamp
    assert 'static let providerBuildDiffSHA = ""' in build_stamp
    patched = pbxproj.read_text(encoding="utf-8")
    assert "GeneratedSources/IPServer/PacketTunnelProvider.swift" in patched


def test_patch_python_build_utility_uses_app_store_valid_module_bundle_ids(tmp_path) -> None:
    xcodeproj = tmp_path / "ObstacleBridge.xcodeproj"
    xcodeproj.mkdir(parents=True)
    pbxproj = xcodeproj / "project.pbxproj"
    pbxproj.write_text(BASELINE_PROJECT, encoding="utf-8")
    utility_path = tmp_path / "Support" / "Python.xcframework" / "build" / "utils.sh"
    utility_path.parent.mkdir(parents=True)
    utility_path.write_text(patcher.PYTHON_UTILS_BUNDLE_ID_LINE, encoding="utf-8")

    assert patcher.patch_python_build_utility(pbxproj) is True
    assert patcher.patch_python_build_utility(pbxproj) is False
    assert patcher.PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE in utility_path.read_text(encoding="utf-8")
    assert "sed 's/\\.-/./g'" in patcher.PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE

    utility_path.write_text(patcher.PYTHON_UTILS_PREVIOUS_APP_STORE_BUNDLE_ID_LINE, encoding="utf-8")
    assert patcher.patch_python_build_utility(pbxproj) is True
    assert patcher.PYTHON_UTILS_APP_STORE_BUNDLE_ID_LINE in utility_path.read_text(encoding="utf-8")


def test_patch_python_dylib_info_template_marks_extension_modules_as_frameworks(tmp_path) -> None:
    xcodeproj = tmp_path / "ObstacleBridge.xcodeproj"
    xcodeproj.mkdir(parents=True)
    pbxproj = xcodeproj / "project.pbxproj"
    pbxproj.write_text(BASELINE_PROJECT, encoding="utf-8")
    template_path = tmp_path / patcher.PYTHON_DYLIB_INFO_TEMPLATE
    template_path.parent.mkdir(parents=True)
    template_path.write_text(
        "<key>CFBundlePackageType</key>\n\t<string>APPL</string>",
        encoding="utf-8",
    )

    assert patcher.patch_python_dylib_info_template(pbxproj) is True
    assert patcher.patch_python_dylib_info_template(pbxproj) is False
    assert "<string>FMWK</string>" in template_path.read_text(encoding="utf-8")
