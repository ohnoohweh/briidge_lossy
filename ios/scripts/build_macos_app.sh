#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/.." && pwd)"
BUILD_VARIANT="${OBSTACLEBRIDGE_MACOS_BUILD_VARIANT:-normal}"
if [ "${BUILD_VARIANT}" = "normal" ]; then
  BUILD_DIR="${IOS_DIR}/build/macos"
else
  BUILD_DIR="${IOS_DIR}/build/macos-${BUILD_VARIANT}"
fi
GENERATED_SWIFT_DIR="${IOS_DIR}/build/generated"
GENERATED_BUILD_STAMP_SWIFT="${GENERATED_SWIFT_DIR}/ObstacleBridgeGeneratedBuildStamp.swift"
BINARY_PATH="${BUILD_DIR}/ObstacleBridgeHostRunner"
BUILD_INFO_JSON="${BUILD_DIR}/ObstacleBridgeHostRunner.build-info.json"
HELPER_BINARY_PATH="${BUILD_DIR}/ObstacleBridgeTunHelper"
PROXY_WORKER_BINARY_PATH="${BUILD_DIR}/ObstacleBridgeProxyWorker"
LOG_WORKER_BINARY_PATH="${BUILD_DIR}/ObstacleBridgeLogCollector"
APP_BUNDLE="${BUILD_DIR}/ObstacleBridge.app"
APP_CONTENTS_DIR="${APP_BUNDLE}/Contents"
APP_MACOS_DIR="${APP_CONTENTS_DIR}/MacOS"
APP_RESOURCES_DIR="${APP_CONTENTS_DIR}/Resources"
APP_LAUNCHDAEMONS_DIR="${APP_CONTENTS_DIR}/Library/LaunchDaemons"
APP_EXECUTABLE="${APP_MACOS_DIR}/ObstacleBridge"
APP_INFO_PLIST="${APP_CONTENTS_DIR}/Info.plist"
APP_BUNDLE_ID="${OBSTACLEBRIDGE_MACOS_BUNDLE_ID:-com.obstaclebridge.macos.ObstacleBridge}"
HELPER_BUNDLE_ID="${OBSTACLEBRIDGE_MACOS_TUN_HELPER_BUNDLE_ID:-com.obstaclebridge.macos.ObstacleBridge.TunHelper}"
HELPER_EXECUTABLE_NAME="ObstacleBridgeTunHelper"
HELPER_PLIST="${APP_LAUNCHDAEMONS_DIR}/${HELPER_BUNDLE_ID}.plist"
APP_CODESIGN_IDENTITY="${OBSTACLEBRIDGE_CODESIGN_IDENTITY:--}"
APP_ENTITLEMENTS="${OBSTACLEBRIDGE_CODESIGN_ENTITLEMENTS:-}"
APP_ICONSET_DIR="${BUILD_DIR}/ObstacleBridge.iconset"
APP_ICON_ICNS="${APP_RESOURCES_DIR}/ObstacleBridge.icns"
APP_ICON_MASTER_PNG="${IOS_DIR}/resources/obstaclebridge-icon-master.png"
APP_ICON_FALLBACK_PNG="${IOS_DIR}/resources/obstaclebridge-icon-1024.png"

cleanup_macos_metadata() {
  # A build must never remove user-owned Finder metadata from the repository
  # checkout. Restrict cleanup to the build output it owns.
  find "${BUILD_DIR}" -name '.DS_Store' -delete 2>/dev/null || true
}

build_macos_app_icon() {
  local icon_source=""

  if [ -f "${APP_ICON_MASTER_PNG}" ]; then
    icon_source="${APP_ICON_MASTER_PNG}"
  elif [ -f "${APP_ICON_FALLBACK_PNG}" ]; then
    icon_source="${APP_ICON_FALLBACK_PNG}"
  fi

  if [ -z "${icon_source}" ]; then
    echo "[build_macos_app] no app icon source found under ios/resources; skipping macOS icon generation"
    return 0
  fi

  if ! command -v sips >/dev/null 2>&1; then
    echo "[build_macos_app] sips is required to generate the macOS app icon" >&2
    return 1
  fi

  if ! command -v iconutil >/dev/null 2>&1; then
    echo "[build_macos_app] iconutil is required to generate the macOS app icon" >&2
    return 1
  fi

  rm -rf "${APP_ICONSET_DIR}"
  mkdir -p "${APP_ICONSET_DIR}"

  local base_size retina_size
  for base_size in 16 32 128 256 512; do
    retina_size=$((base_size * 2))
    sips -z "${base_size}" "${base_size}" "${icon_source}" --out "${APP_ICONSET_DIR}/icon_${base_size}x${base_size}.png" >/dev/null
    sips -z "${retina_size}" "${retina_size}" "${icon_source}" --out "${APP_ICONSET_DIR}/icon_${base_size}x${base_size}@2x.png" >/dev/null
  done

  iconutil -c icns "${APP_ICONSET_DIR}" -o "${APP_ICON_ICNS}"
  rm -rf "${APP_ICONSET_DIR}"
}

trap cleanup_macos_metadata EXIT

if command -v swiftc >/dev/null 2>&1; then
  SWIFTC_CMD="$(command -v swiftc)"
elif command -v xcrun >/dev/null 2>&1; then
  SWIFTC_CMD="$(xcrun --find swiftc)"
else
  SWIFTC_CMD=""
fi

if [ -z "${SWIFTC_CMD}" ]; then
  echo "[build_macos_app] swiftc is required" >&2
  exit 1
fi

SWIFT_EXTRA_FLAGS=("-strict-concurrency=complete")
echo "[build_macos_app] preparing pinned Core Crypto module"
(cd "${REPO_ROOT}" && swift build --target ObstacleBridgeCore)
CORE_CRYPTO_MODULE_DIR="$(find "${REPO_ROOT}/.build" -path '*/debug/Modules' -type d -print -quit)"
if [ -z "${CORE_CRYPTO_MODULE_DIR}" ]; then
  echo "[build_macos_app] unable to locate the pinned Crypto module" >&2
  exit 1
fi
# Apple swift-crypto forwards `Crypto` to CryptoKit and emits no libCrypto
# artifact. The module include path is sufficient for raw-source compilation.
SWIFT_EXTRA_FLAGS+=("-I" "${CORE_CRYPTO_MODULE_DIR}")
if [ "${OBSTACLEBRIDGE_SWIFT_FAILURE_INJECTION:-0}" = "1" ]; then
  SWIFT_EXTRA_FLAGS+=("-DOBSTACLEBRIDGE_FAILURE_INJECTION")
fi
SWIFT_EXTRA_FLAGS_EXPANDED=("${SWIFT_EXTRA_FLAGS[@]-}")

if [ -x "${REPO_ROOT}/.venv/bin/python" ]; then
  PYTHON_CMD="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_CMD="python3"
fi

mkdir -p "${BUILD_DIR}"

echo "[build_macos_app] refreshing embedded build metadata"
"${PYTHON_CMD}" "${REPO_ROOT}/scripts/write_build_info.py"

echo "[build_macos_app] compiling macOS Swift host runner"
"${SWIFTC_CMD}" \
  "${SWIFT_EXTRA_FLAGS_EXPANDED[@]}" \
  -o "${BINARY_PATH}" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAPI.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAuth.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminSecretRevealPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAuthPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigChallenge.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigChallengePolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeConfigSecretPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeConfigSecretCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminSnapshotSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminWebSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTelemetryMTLSUploader.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeCrypto.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxEgressSequencer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeBoundedDataFIFO.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCompatibilityCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskTransportAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePeerAddressProtocolRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayLayerTransportAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeDeliveryFenceRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperService.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperContract.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperProtocolV1.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunHelperXPCTransport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperClient.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeMacOSProtocolV1TunHelperServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunPing.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunProbeDiagnosticsPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunProbeDiagnosticsSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunProbeAddressResolver.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeNativeServiceSpec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeProxyConnections.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayConnectionPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeProxyServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeProxyProtocolPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeProxyWorkerSupervisor.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeLogWorkerSupervisor.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeWorkerIPC.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeNativeAdminWorker.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayChannelCore.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeAppleOverlayChannelAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeOverlayConnectionSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePeerAddressPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgePeerAddressResolver.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeRuntimeConfig.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeConfigPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeManagedLogFile.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePacketTunnelRoutePolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOnboarding.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebAdminServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebAdminLiveTopicPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAppleServiceCatalog.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxUdpRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxTunRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxTcpRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeChannelMuxTCPTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeUdpOverlayCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeUdpOverlayPeerRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeUdpOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompressLayerRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayStackPlanner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeBinaryCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCore.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPSKTranscript.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompression.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeMyUDPCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeControlChunkCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeServiceCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeServiceCatalog.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePacketModel.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeMetrics.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetry.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetrySpool.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetryUploadPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketPayloadCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayCoordinator.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayBackpressure.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayEnvelope.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxSession.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTcpOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTcpOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeQuicOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeQuicOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeNativeAdminMacOSService.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeNativePeerWorker.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunnerMain.swift"

if [ "${OBSTACLEBRIDGE_MACOS_HOST_RUNNER_ONLY:-0}" = "1" ]; then
  echo "[build_macos_app] host-runner-only build complete"
  exit 0
fi

echo "[build_macos_app] compiling macOS TUN privileged helper skeleton"
"${SWIFTC_CMD}" \
  "${SWIFT_EXTRA_FLAGS_EXPANDED[@]}" \
  -o "${HELPER_BINARY_PATH}" \
  "${GENERATED_BUILD_STAMP_SWIFT}" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperService.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperContract.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperProtocolV1.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunHelperXPCTransport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperClient.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeWorkerIPC.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeMacOSProtocolV1TunHelperServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeTunPrivilegedHelperMain.swift"

echo "[build_macos_app] compiling macOS proxy worker"
"${SWIFTC_CMD}" \
  "${SWIFT_EXTRA_FLAGS_EXPANDED[@]}" \
  -o "${PROXY_WORKER_BINARY_PATH}" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeWorkerIPC.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeProxyWorker/main.swift"

echo "[build_macos_app] compiling macOS log collector"
"${SWIFTC_CMD}" \
  "${SWIFT_EXTRA_FLAGS_EXPANDED[@]}" \
  -o "${LOG_WORKER_BINARY_PATH}" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeWorkerIPC.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeLogCollector/main.swift"

echo "[build_macos_app] preparing macOS app bundle"
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_MACOS_DIR}" "${APP_RESOURCES_DIR}" "${APP_LAUNCHDAEMONS_DIR}"

echo "[build_macos_app] generating macOS app icon"
build_macos_app_icon

echo "[build_macos_app] compiling macOS app executable"
"${SWIFTC_CMD}" \
  "${SWIFT_EXTRA_FLAGS_EXPANDED[@]}" \
  -o "${APP_EXECUTABLE}" \
  "${GENERATED_BUILD_STAMP_SWIFT}" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAPI.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAuth.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminSecretRevealPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminAuthPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigChallenge.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigChallengePolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminConfigSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeConfigSecretPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeConfigSecretCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminSnapshotSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAdminWebSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTelemetryMTLSUploader.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeCrypto.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxEgressSequencer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeBoundedDataFIFO.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxCompatibilityCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPskTransportAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePeerAddressProtocolRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayLayerTransportAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeDeliveryFenceRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperService.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperContract.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunHelperProtocolV1.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunHelperXPCTransport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeMacOSTunHelperClient.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunPing.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunProbeDiagnosticsPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTunProbeDiagnosticsSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTunProbeAddressResolver.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeNativeServiceSpec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeNativeProxyConnections.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayConnectionPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeProxyServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeProxyProtocolPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeProxyWorkerSupervisor.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeLogWorkerSupervisor.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeWorkerIPC.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayChannelCore.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeAppleOverlayChannelAdapter.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeOverlayConnectionSupport.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePeerAddressPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgePeerAddressResolver.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeRuntimeConfig.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeConfigPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeManagedLogFile.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePacketTunnelRoutePolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOnboarding.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebAdminServer.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebAdminLiveTopicPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeAppleServiceCatalog.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxUdpRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxTunRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxTcpRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeChannelMuxTCPTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeUdpOverlayCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeUdpOverlayPeerRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeUdpOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompressLayerRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayStackPlanner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeBinaryCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCore.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkPSKTranscript.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompression.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeMyUDPCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeSecureLinkFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayFrameCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeControlChunkCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeServiceCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeServiceCatalog.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgePacketModel.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeMetrics.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetry.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetrySpool.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTelemetryUploadPolicy.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketPayloadCodec.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayCoordinator.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayBackpressure.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayEnvelope.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeChannelMuxSession.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeTcpOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeTcpOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeCore/ObstacleBridgeQuicOverlayRuntime.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeQuicOverlayTransportOwner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeHostRunner.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeNativePeerWorker.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeiOS/ObstacleBridgeTunnelControl.swift" \
  "${REPO_ROOT}/swift/Sources/ObstacleBridgeMacOS/ObstacleBridgeMacAppMain.swift"

cat > "${APP_INFO_PLIST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>ObstacleBridge</string>
  <key>CFBundleIdentifier</key>
  <string>${APP_BUNDLE_ID}</string>
  <key>CFBundleIconFile</key>
  <string>ObstacleBridge</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>ObstacleBridge</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
EOF

cp -R "${REPO_ROOT}/admin_web" "${APP_RESOURCES_DIR}/admin_web"
cp -R "${REPO_ROOT}/web" "${APP_RESOURCES_DIR}/web"
mkdir -p "${APP_RESOURCES_DIR}/scripts"
cp "${REPO_ROOT}/scripts/client-tun-hook-macos.sh" "${APP_RESOURCES_DIR}/scripts/client-tun-hook-macos.sh"
cp "${REPO_ROOT}/scripts/server-tun-hook-macos.sh" "${APP_RESOURCES_DIR}/scripts/server-tun-hook-macos.sh"
chmod 755 "${APP_RESOURCES_DIR}/scripts/client-tun-hook-macos.sh" "${APP_RESOURCES_DIR}/scripts/server-tun-hook-macos.sh"

echo "[build_macos_app] writing build identification sidecar"
cp "${REPO_ROOT}/ios/build/generated/obstaclebridge-build-info.json" "${BUILD_INFO_JSON}"

cp "${BUILD_INFO_JSON}" "${APP_RESOURCES_DIR}/ObstacleBridge.build-info.json"
cp "${BINARY_PATH}" "${APP_MACOS_DIR}/ObstacleBridgeHostRunner"
chmod 755 "${APP_MACOS_DIR}/ObstacleBridgeHostRunner"
cp "${HELPER_BINARY_PATH}" "${APP_MACOS_DIR}/${HELPER_EXECUTABLE_NAME}"
chmod 755 "${APP_MACOS_DIR}/${HELPER_EXECUTABLE_NAME}"
cp "${PROXY_WORKER_BINARY_PATH}" "${APP_MACOS_DIR}/ObstacleBridgeProxyWorker"
chmod 755 "${APP_MACOS_DIR}/ObstacleBridgeProxyWorker"
cp "${LOG_WORKER_BINARY_PATH}" "${APP_MACOS_DIR}/ObstacleBridgeLogCollector"
chmod 755 "${APP_MACOS_DIR}/ObstacleBridgeLogCollector"

cat > "${HELPER_PLIST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${HELPER_BUNDLE_ID}</string>
  <key>AssociatedBundleIdentifiers</key>
  <array>
    <string>${APP_BUNDLE_ID}</string>
  </array>
  <key>MachServices</key>
  <dict>
    <key>${HELPER_BUNDLE_ID}.xpc</key>
    <true/>
  </dict>
  <key>BundleProgram</key>
  <string>Contents/MacOS/${HELPER_EXECUTABLE_NAME}</string>
  <key>RunAtLoad</key>
  <false/>
</dict>
</plist>
EOF

if [ "${APP_CODESIGN_IDENTITY}" != "off" ]; then
  # SMAppService launches this as a separate system daemon.  It needs both an
  # explicit signature and the identifier declared by its LaunchDaemon plist.
  # The host runner is another nested executable, and signing the outer app
  # bundle requires it to have a valid signature first.
  echo "[build_macos_app] codesigning macOS host runner"
  codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${APP_BUNDLE_ID}.HostRunner" --timestamp=none "${APP_MACOS_DIR}/ObstacleBridgeHostRunner"
  echo "[build_macos_app] codesigning macOS TUN helper"
  codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${HELPER_BUNDLE_ID}" --timestamp=none "${APP_MACOS_DIR}/${HELPER_EXECUTABLE_NAME}"
  echo "[build_macos_app] codesigning macOS proxy worker"
  codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${APP_BUNDLE_ID}.ProxyWorker" --timestamp=none "${APP_MACOS_DIR}/ObstacleBridgeProxyWorker"
  echo "[build_macos_app] codesigning macOS log collector"
  codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${APP_BUNDLE_ID}.LogCollector" --timestamp=none "${APP_MACOS_DIR}/ObstacleBridgeLogCollector"
  echo "[build_macos_app] codesigning app bundle"
  CODESIGN_ARGS=(
    --force
    --sign "${APP_CODESIGN_IDENTITY}"
    --timestamp=none
  )
  if [ -n "${APP_ENTITLEMENTS}" ]; then
    echo "[build_macos_app] using custom entitlements: ${APP_ENTITLEMENTS}"
    CODESIGN_ARGS+=(--entitlements "${APP_ENTITLEMENTS}")
  else
    echo "[build_macos_app] signing without extra entitlements so the standalone app remains launchable"
  fi
  codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}"
fi

echo "[build_macos_app] build completed"
echo "[build_macos_app] binary: ${BINARY_PATH}"
echo "[build_macos_app] build info: ${BUILD_INFO_JSON}"
echo "[build_macos_app] app bundle: ${APP_BUNDLE}"
