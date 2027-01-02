from __future__ import annotations

import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SHARED_NATIVE_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeAppleShared"
CORE_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeCore"


def _compile_swift_udp_tun_probe(source_path: Path, binary_path: Path) -> None:
    swiftc = shutil.which("swiftc")
    if not swiftc:
        pytest.skip("swiftc is required for swift_udp TUN helper tests")
    command = [
        swiftc,
        "-o",
        str(binary_path),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeCompression.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeNativeServiceSpec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminAPI.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOnboarding.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminConfigSupport.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminWebSupport.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeBinaryCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeChannelMuxFrameCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeChannelMuxSession.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeControlChunkCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeServiceCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeBoundedDataFIFO.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeMyUDPCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgePacketModel.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOverlayStackPlanner.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgePeerAddressPolicy.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgePeerAddressResolver.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgePacketTunnelRoutePolicy.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOverlayFrameCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTunRuntime.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeRuntimeMetrics.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayPeerRuntime.swift"),
        str(source_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(
            f"swiftc failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
        )


def test_ios_swift_udp_tun_helper_probe_covers_provider_tun_path(tmp_path: Path) -> None:
    source_path = tmp_path / "SwiftUDPTunProbe.swift"
    binary_path = tmp_path / "swift-udp-tun-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation

            enum ProbeError: Error {
                case badState(String)
            }

            struct CapturedMuxFrame {
                var chanID: Int
                var mtype: String
                var packetText: String
                var allocated: Bool?

                func jsonObject() -> [String: Any] {
                    [
                        "chan_id": chanID,
                        "mtype": mtype,
                        "packet_text": packetText,
                        "allocated": allocated ?? NSNull(),
                    ]
                }
            }

            private func mtypeName(_ value: ObstacleBridgeChannelMuxCodec.MType) -> String {
                switch value {
                case .data:
                    return "data"
                case .open:
                    return "open"
                case .close:
                    return "close"
                case .remoteServicesSetV1:
                    return "remote_services_set_v1"
                case .remoteServicesSetV2:
                    return "remote_services_set_v2"
                case .dataFrag:
                    return "data_frag"
                case .remoteServicesSetV2Chunk:
                    return "remote_services_set_v2_chunk"
                case .openChunk:
                    return "open_chunk"
                case .serviceReject:
                    return "service_reject"
                }
            }

            final class SwiftUDPTunBridgeHarness {
                let mtu: Int
                let tunSpec: ObstacleBridgeChannelMuxCodec.ServiceSpec
                let muxRuntime: ObstacleBridgeChannelMuxTunRuntime
                let overlayRuntime: ObstacleBridgeUdpOverlayPeerRuntime

                init(instanceID: UInt64, connectionSeq: UInt32, tunIfname: String, mtu: Int) {
                    self.mtu = mtu
                    self.tunSpec = ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: tunIfname, mtu: mtu)
                    self.muxRuntime = ObstacleBridgeChannelMuxTunRuntime(
                        instanceID: instanceID,
                        connectionSeq: connectionSeq,
                        localSpec: ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: tunIfname, mtu: mtu)
                    )
                    self.overlayRuntime = ObstacleBridgeUdpOverlayPeerRuntime()
                }

                func sendLocalPacket(_ packet: Data, nowNS: UInt64) throws -> (datagrams: [Data], muxFrames: [CapturedMuxFrame]) {
                    guard let snapshot = try muxRuntime.handleLocalTunPacket(
                        packet: packet,
                        mtu: mtu,
                        spec: tunSpec,
                        overlayConnected: true,
                        acceptingEnabled: true
                    ) else {
                        throw ProbeError.badState("local tun packet rejected")
                    }
                    var datagrams: [Data] = []
                    var muxFrames: [CapturedMuxFrame] = []
                    for payload in snapshot.frames {
                        guard let frame = ObstacleBridgeChannelMuxCodec.unpackMux(payload) else {
                            throw ProbeError.badState("failed to unpack outbound mux frame")
                        }
                        let packetText = frame.mtype == .data ? (String(data: frame.body, encoding: .utf8) ?? "") : ""
                        muxFrames.append(
                            CapturedMuxFrame(
                                chanID: frame.chanID,
                                mtype: mtypeName(frame.mtype),
                                packetText: packetText,
                                allocated: frame.mtype == .open ? snapshot.allocatedChannel : nil
                            )
                        )
                        let overlaySnapshot = try overlayRuntime.sendApplicationPayload(payload, nowNS: nowNS, echoNS: 0)
                        datagrams.append(contentsOf: overlaySnapshot.frames)
                    }
                    return (datagrams, muxFrames)
                }

                func receiveDatagrams(_ datagrams: [Data], nowNS: UInt64) throws -> [Data] {
                    var packets: [Data] = []
                    for datagram in datagrams {
                        guard let frame = ObstacleBridgeUdpOverlayCodec.parseProtocolFrame(datagram) else {
                            throw ProbeError.badState("failed to parse overlay frame")
                        }
                        guard frame.ptype == ObstacleBridgeUdpOverlayCodec.ptypeData else {
                            continue
                        }
                        let snapshot = try overlayRuntime.handleInboundDataFrame(
                            frame: datagram,
                            nowNS: nowNS,
                            txNS: frame.txNS,
                            echoNS: frame.echoNS,
                            sendPortPresent: true
                        )
                        for payload in snapshot.completedPayloads {
                            guard let muxFrame = ObstacleBridgeChannelMuxCodec.unpackMux(payload) else {
                                throw ProbeError.badState("failed to unpack inbound mux payload")
                            }
                            switch muxFrame.mtype {
                            case .open:
                                _ = muxRuntime.handleInboundTunOpen(chanID: muxFrame.chanID, payload: muxFrame.body, counter: muxFrame.counter)
                            case .openChunk:
                                _ = muxRuntime.handleInboundTunOpenChunk(chanID: muxFrame.chanID, payload: muxFrame.body, counter: muxFrame.counter)
                            case .data:
                                let tunSnapshot = muxRuntime.handleInboundTunData(chanID: muxFrame.chanID, body: muxFrame.body, mtu: mtu, counter: muxFrame.counter)
                                if let packet = tunSnapshot.packet, tunSnapshot.delivered {
                                    packets.append(packet)
                                }
                            case .dataFrag:
                                let tunSnapshot = muxRuntime.handleInboundTunFragment(chanID: muxFrame.chanID, payload: muxFrame.body, mtu: mtu, counter: muxFrame.counter)
                                if let packet = tunSnapshot.packet, tunSnapshot.delivered {
                                    packets.append(packet)
                                }
                            case .close:
                                _ = muxRuntime.handleInboundTunClose(chanID: muxFrame.chanID, counter: muxFrame.counter)
                            default:
                                continue
                            }
                        }
                    }
                    return packets
                }
            }

            @main
            struct SwiftUDPTunProbe {
                static func main() throws {
                    let proactiveSpec = ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: "ios-utun", mtu: 1400)
                    let proactiveRuntime = ObstacleBridgeChannelMuxTunRuntime(
                        instanceID: 0x3000000000000003,
                        connectionSeq: 0x30303030,
                        localSpec: proactiveSpec
                    )
                    let initialProactiveOpen = try proactiveRuntime.openLocalTunChannelIfNeeded(spec: proactiveSpec)
                    let duplicateProactiveOpen = try proactiveRuntime.openLocalTunChannelIfNeeded(spec: proactiveSpec)
                    let replayedOpen = try proactiveRuntime.reannounceLocalTunChannel(spec: proactiveSpec)
                    proactiveRuntime.resetTransportEpoch()
                    let replayAfterReset = try proactiveRuntime.reannounceLocalTunChannel(spec: proactiveSpec)
                    let recoveredProactiveOpen = try proactiveRuntime.openLocalTunChannelIfNeeded(spec: proactiveSpec)

                    let sender = SwiftUDPTunBridgeHarness(
                        instanceID: 0x1000000000000001,
                        connectionSeq: 0x10101010,
                        tunIfname: "ios-utun",
                        mtu: 1400
                    )
                    let receiver = SwiftUDPTunBridgeHarness(
                        instanceID: 0x2000000000000002,
                        connectionSeq: 0x20202020,
                        tunIfname: "ios-utun",
                        mtu: 1400
                    )

                    let senderPacket = Data("packet-from-sender".utf8)
                    let firstSend = try sender.sendLocalPacket(senderPacket, nowNS: 1_000_000)
                    let receiverPackets = try receiver.receiveDatagrams(firstSend.datagrams, nowNS: 2_000_000)

                    let receiverReply = Data("packet-from-receiver".utf8)
                    let replySend = try receiver.sendLocalPacket(receiverReply, nowNS: 3_000_000)
                    let senderPackets = try sender.receiveDatagrams(replySend.datagrams, nowNS: 4_000_000)

                    // Shared-TUN server traffic for a sibling peer can consume
                    // a sender-local ChannelMux counter. The receiver must
                    // retain the bound authenticated TUN channel rather than
                    // blackholing all later packets after that gap.
                    let discontinuousInbound = receiver.muxRuntime.handleInboundTunData(
                        chanID: 1,
                        body: Data("packet-after-sibling-peer".utf8),
                        mtu: 1400,
                        counter: 3
                    )

                    let payload: [String: Any] = [
                        "tun_spec": [
                            "l_proto": sender.tunSpec.lProto,
                            "l_bind": sender.tunSpec.lBind,
                            "l_port": sender.tunSpec.lPort,
                            "r_proto": sender.tunSpec.rProto,
                            "r_host": sender.tunSpec.rHost,
                            "r_port": sender.tunSpec.rPort,
                        ],
                        "proactive_open_frame_types": try (initialProactiveOpen?.frames ?? []).map { frameData in
                            guard let frame = ObstacleBridgeChannelMuxCodec.unpackMux(frameData) else {
                                throw ProbeError.badState("failed to unpack proactive mux frame")
                            }
                            return mtypeName(frame.mtype)
                        },
                        "proactive_open_channel": initialProactiveOpen?.chanID ?? -1,
                        "proactive_open_duplicate": duplicateProactiveOpen != nil,
                        "proactive_replay_frame": replayedOpen.flatMap { ObstacleBridgeChannelMuxCodec.unpackMux($0) }.map {
                            ["chan_id": $0.chanID, "mtype": mtypeName($0.mtype), "counter": $0.counter] as [String: Any]
                        } ?? [:],
                        "proactive_replay_after_reset": replayAfterReset != nil,
                        "proactive_recovered_frame_types": try (recoveredProactiveOpen?.frames ?? []).map { frameData in
                            guard let frame = ObstacleBridgeChannelMuxCodec.unpackMux(frameData) else {
                                throw ProbeError.badState("failed to unpack recovered proactive mux frame")
                            }
                            return mtypeName(frame.mtype)
                        },
                        "proactive_connection_seq": proactiveRuntime.currentConnectionSeq(),
                        "first_send_mux_frames": firstSend.muxFrames.map { $0.jsonObject() },
                        "first_send_overlay_frame_count": firstSend.datagrams.count,
                        "receiver_packets": receiverPackets.map { String(data: $0, encoding: .utf8) ?? "" },
                        "reply_send_mux_frames": replySend.muxFrames.map { $0.jsonObject() },
                        "reply_send_overlay_frame_count": replySend.datagrams.count,
                        "sender_packets": senderPackets.map { String(data: $0, encoding: .utf8) ?? "" },
                        "discontinuous_inbound": [
                            "delivered": discontinuousInbound.delivered,
                            "counter_discontinuity": discontinuousInbound.counterDiscontinuity,
                            "packet_text": discontinuousInbound.packet.flatMap { String(data: $0, encoding: .utf8) } ?? "",
                        ],
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_udp_tun_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=False, timeout=30)
    if completed.returncode != 0:
        raise AssertionError(
            f"probe failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
        )
    payload = json.loads(completed.stdout)

    assert payload["tun_spec"] == {
        "l_proto": "tun",
        "l_bind": "ios-utun",
        "l_port": 1400,
        "r_proto": "tun",
        "r_host": "ios-utun",
        "r_port": 1400,
    }
    assert payload["proactive_open_frame_types"] == ["open"]
    assert payload["proactive_open_channel"] == 1
    assert payload["proactive_open_duplicate"] is False
    assert payload["proactive_replay_frame"] == {"chan_id": 1, "mtype": "open", "counter": 0}
    assert payload["proactive_replay_after_reset"] is False
    assert payload["proactive_recovered_frame_types"] == ["open"]
    assert payload["proactive_connection_seq"] == 0x30303031
    assert payload["first_send_mux_frames"] == [
        {
            "chan_id": 1,
            "mtype": "open",
            "packet_text": "",
            "allocated": True,
        },
        {
            "chan_id": 1,
            "mtype": "data",
            "packet_text": "packet-from-sender",
            "allocated": None,
        },
    ]
    assert payload["first_send_overlay_frame_count"] == 2
    assert payload["receiver_packets"] == ["packet-from-sender"]
    assert payload["reply_send_mux_frames"] == [
        {
            "chan_id": 1,
            "mtype": "data",
            "packet_text": "packet-from-receiver",
            "allocated": None,
        }
    ]
    assert payload["reply_send_overlay_frame_count"] == 1
    assert payload["sender_packets"] == ["packet-from-receiver"]
    assert payload["discontinuous_inbound"] == {
        "delivered": True,
        "counter_discontinuity": True,
        "packet_text": "packet-after-sibling-peer",
    }
