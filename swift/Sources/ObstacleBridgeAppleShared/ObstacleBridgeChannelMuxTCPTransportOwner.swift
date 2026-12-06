import Foundation
import Network

/// Owns every channel and pending write on its injected serial queue.
final class ObstacleBridgeChannelMuxTCPTransportOwner: @unchecked Sendable {
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_overlay_connection_drivers_keep_callbacks_on_owner_queue
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_channel_mux_tcp_owner_keeps_network_callbacks_on_owner_queue
    typealias EventSink = (String, [String: Any]) -> Void
    typealias MuxFrameSink = ([Data]) -> Void
    typealias MetricSink = (String) -> Void
    enum TransportEvent {
        case clientAccepted(chanID: Int, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec, connected: Bool)
        case clientConnected(chanID: Int, localHost: String?, localPort: Int?)
        case clientInbound(chanID: Int, bytes: Int)
        case clientOutbound(chanID: Int, bytes: Int)
        case clientClosed(chanID: Int)
        case serverConnected(chanID: Int)
        case serverInbound(chanID: Int, bytes: Int)
        case serverOutbound(chanID: Int, bytes: Int)
        case serverClosed(chanID: Int)
    }
    typealias TransportEventSink = (TransportEvent) -> Void

    struct BackpressureSnapshot {
        var queuedBuffers: Int
        var drainActive: Bool
    }

    /// Network.framework applies socket-level backpressure when a send
    /// completion is delivered.  Keep only one such send in flight per mux
    /// channel so a busy peer cannot leave an unbounded chain of completion
    /// closures behind.  The state is also the owner of the completion's
    /// lifecycle: close and stop remove it before cancelling the connection.
    private enum ConnectionRole {
        case server
        case client
    }

    private struct PendingTCPWrites {
        let buffers = ObstacleBridgeBoundedDataFIFO(limits: .init(
            maximumItems: 128, maximumBytes: 2 * 1_024 * 1_024, maximumAge: 60
        ))
        var isDraining = false
    }

    private let runtime: ObstacleBridgeChannelMuxTcpRuntime
    private let queue: DispatchQueue
    private let eventPrefix: String
    private let eventSink: EventSink?
    private let muxFrameSink: MuxFrameSink
    private let metricSink: MetricSink?
    private let transportEventSink: TransportEventSink?
    private let overlayConnectedProvider: () -> Bool
    private let activateClientOnReady: Bool
    private let maxReadSize: Int

    private var serverConnections: [Int: NWConnection] = [:]
    private var pendingServerOpenFrames: [Int: ObstacleBridgeBoundedDataFIFO] = [:]
    private var startedServerChannels: Set<Int> = []
    private var clientConnections: [Int: NWConnection] = [:]
    private var clientServiceSpecs: [Int: ObstacleBridgeChannelMuxCodec.ServiceSpec] = [:]
    private var activatedClientChannels: Set<Int> = []
    private var pendingTCPWrites: [Int: PendingTCPWrites] = [:]
    private var active = true

    init(
        runtime: ObstacleBridgeChannelMuxTcpRuntime = ObstacleBridgeChannelMuxTcpRuntime(),
        sessionMaxAppPayload: Int = 65535,
        queue: DispatchQueue,
        eventPrefix: String,
        eventSink: EventSink? = nil,
        muxFrameSink: @escaping MuxFrameSink,
        metricSink: MetricSink? = nil,
        transportEventSink: TransportEventSink? = nil,
        overlayConnectedProvider: @escaping () -> Bool = { true },
        activateClientOnReady: Bool = false
    ) {
        self.runtime = runtime
        self.queue = queue
        self.eventPrefix = eventPrefix
        self.eventSink = eventSink
        self.muxFrameSink = muxFrameSink
        self.metricSink = metricSink
        self.transportEventSink = transportEventSink
        self.overlayConnectedProvider = overlayConnectedProvider
        self.activateClientOnReady = activateClientOnReady
        self.maxReadSize = max(1, sessionMaxAppPayload - ObstacleBridgeChannelMuxCodec.muxHeaderSize)
    }

    var serverConnectionCount: Int {
        serverConnections.count
    }

    var clientConnectionCount: Int {
        clientConnections.count
    }

    /// Called on `queue`; primarily useful to assert that close paths leave no
    /// queued Network.framework completion work for a departed mux channel.
    func backpressureSnapshot(chanID: Int) -> BackpressureSnapshot {
        let pending = pendingTCPWrites[chanID]
        return BackpressureSnapshot(
            queuedBuffers: pending?.buffers.count ?? 0,
            drainActive: pending?.isDraining ?? false
        )
    }

    func stop() {
        guard active else {
            return
        }
        active = false
        pendingTCPWrites.values.forEach { $0.buffers.removeAll() }
        pendingTCPWrites.removeAll()
        for connection in serverConnections.values {
            cancelConnection(connection)
        }
        for connection in clientConnections.values {
            cancelConnection(connection)
        }
        serverConnections.removeAll()
        pendingServerOpenFrames.values.forEach { $0.removeAll() }
        pendingServerOpenFrames.removeAll()
        startedServerChannels.removeAll()
        clientConnections.removeAll()
        clientServiceSpecs.removeAll()
        activatedClientChannels.removeAll()
    }

    func acceptLocalConnection(
        _ connection: NWConnection,
        spec: ObstacleBridgeChannelMuxCodec.ServiceSpec
    ) -> Int? {
        guard active else {
            cancelConnection(connection)
            return nil
        }
        do {
            eventSink?("\(eventPrefix)_tcp_server_accept_attempt", [
                "service_id": spec.svcID,
                "service_name": spec.name ?? "",
                "listen_host": spec.lBind,
                "listen_port": spec.lPort,
                "target_host": spec.rHost,
                "target_port": spec.rPort,
                "overlay_connected": overlayConnectedProvider(),
            ])
            guard let acceptSnapshot = try runtime.handleAcceptedServerConnection(
                spec: spec,
                overlayConnected: overlayConnectedProvider(),
                acceptingEnabled: true
            ) else {
                eventSink?("\(eventPrefix)_tcp_server_accept_rejected", [
                    "service_id": spec.svcID,
                    "service_name": spec.name ?? "",
                    "overlay_connected": overlayConnectedProvider(),
                ])
                cancelConnection(connection)
                return nil
            }
            let chanID = acceptSnapshot.chanID
            serverConnections[chanID] = connection
            metricSink?("server_accepted")
            eventSink?("\(eventPrefix)_tcp_server_accepted", [
                "chan_id": chanID,
                "service_id": spec.svcID,
                "service_name": spec.name ?? "",
                "open_frames": acceptSnapshot.frames.count,
                "overlay_connected": overlayConnectedProvider(),
            ])
            connection.stateUpdateHandler = { [weak self] state in
                guard let owner = self else { return }
                owner.queue.async { owner.handleServerConnectionState(state, chanID: chanID) }
            }
            connection.start(queue: queue)
            let openFrames = ObstacleBridgeBoundedDataFIFO(limits: .init(
                maximumItems: 32, maximumBytes: 512 * 1_024, maximumAge: 30
            ))
            for frame in acceptSnapshot.frames { _ = openFrames.append(frame) }
            pendingServerOpenFrames[chanID] = openFrames
            return chanID
        } catch {
            eventSink?("\(eventPrefix)_tcp_accept_failed", ["service_id": spec.svcID, "error": error.localizedDescription])
            cancelConnection(connection)
            return nil
        }
    }

    func handleInboundMuxFrame(_ frame: ObstacleBridgeChannelMuxCodec.MuxFrame) {
        guard active else {
            return
        }
        if let connection = serverConnections[frame.chanID] {
            switch frame.mtype {
            case .data:
                let snapshot = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpServerData) {
                    runtime.handleInboundServerData(chanID: frame.chanID, body: frame.body, counter: frame.counter)
                }
                for buffer in snapshot.writtenBuffers {
                    enqueueTCPWrite(connection, payload: buffer, chanID: frame.chanID, role: .server, event: "\(eventPrefix)_tcp_server_write_failed")
                    transportEventSink?(.serverInbound(chanID: frame.chanID, bytes: buffer.count))
                }
            case .close:
                ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClose) {
                    let snapshot = runtime.handleInboundServerClose(chanID: frame.chanID, counter: frame.counter)
                    if snapshot.localConnectionClosed {
                        cancelTCPWriteDrain(chanID: frame.chanID)
                        serverConnections.removeValue(forKey: frame.chanID)
                        cancelConnection(connection)
                        transportEventSink?(.serverClosed(chanID: frame.chanID))
                    }
                }
            case .serviceReject:
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_channel_mux_tcp_owner_keeps_network_callbacks_on_owner_queue
                eventSink?("\(eventPrefix)_tcp_service_reject_received", ["chan_id": frame.chanID])
            default:
                break
            }
            return
        }

        switch frame.mtype {
        case .open:
            ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientOpen) {
                eventSink?("\(eventPrefix)_tcp_client_open_received", ["chan_id": frame.chanID, "bytes": frame.body.count])
                handleInboundClientOpen(chanID: frame.chanID, payload: frame.body, counter: frame.counter)
            }
        case .openChunk:
            ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientOpen) {
                eventSink?("\(eventPrefix)_tcp_client_open_chunk_received", ["chan_id": frame.chanID, "bytes": frame.body.count])
                handleInboundClientOpenChunk(chanID: frame.chanID, payload: frame.body, counter: frame.counter)
            }
        case .data:
            let snapshot = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientData) {
                let snapshot = runtime.handleInboundClientData(chanID: frame.chanID, body: frame.body, counter: frame.counter)
                eventSink?("\(eventPrefix)_tcp_client_data_received", [
                    "chan_id": frame.chanID,
                    "bytes": frame.body.count,
                    "buffered": snapshot.buffered,
                    "sent_immediately": snapshot.sentImmediately,
                    "pending_count": snapshot.pendingCount,
                    "local_connection_present": clientConnections[frame.chanID] != nil,
                ])
                return snapshot
            }
            if let connection = clientConnections[frame.chanID] {
                for buffer in snapshot.writtenBuffers {
                    enqueueTCPWrite(connection, payload: buffer, chanID: frame.chanID, role: .client, event: "\(eventPrefix)_tcp_client_write_failed")
                    transportEventSink?(.clientInbound(chanID: frame.chanID, bytes: buffer.count))
                }
            } else if snapshot.buffered || snapshot.sentImmediately {
                transportEventSink?(.clientInbound(chanID: frame.chanID, bytes: frame.body.count))
            }
        case .close:
            ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClose) {
                let snapshot = runtime.handleInboundClientClose(chanID: frame.chanID, counter: frame.counter)
                if snapshot.closed {
                    cancelTCPWriteDrain(chanID: frame.chanID)
                    if let connection = clientConnections.removeValue(forKey: frame.chanID) {
                        cancelConnection(connection)
                    }
                    clientServiceSpecs.removeValue(forKey: frame.chanID)
                }
                activatedClientChannels.remove(frame.chanID)
                transportEventSink?(.clientClosed(chanID: frame.chanID))
            }
        default:
            break
        }
    }

    private func handleServerConnectionState(_ state: NWConnection.State, chanID: Int) {
        switch state {
        case .ready:
            eventSink?("\(eventPrefix)_tcp_server_connection_ready", ["chan_id": chanID])
            if !startedServerChannels.contains(chanID) {
                startedServerChannels.insert(chanID)
                receiveFromServerConnection(chanID: chanID)
                if let frames = pendingServerOpenFrames.removeValue(forKey: chanID) {
                    muxFrameSink(frames.drainAll())
                }
            }
            transportEventSink?(.serverConnected(chanID: chanID))
        case .failed(let error):
            eventSink?("\(eventPrefix)_tcp_server_connection_failed", ["chan_id": chanID, "error": error.localizedDescription])
            closeServerConnection(chanID: chanID)
        case .cancelled:
            closeServerConnection(chanID: chanID)
        default:
            break
        }
    }

    private func receiveFromServerConnection(chanID: Int) {
        guard active, let connection = serverConnections[chanID] else {
            return
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: maxReadSize) { [weak self] data, _, isComplete, error in
            guard let owner = self else { return }
            owner.queue.async {
                guard owner.active else { return }
                if let data, !data.isEmpty {
                    owner.eventSink?("\(owner.eventPrefix)_tcp_server_data_read", ["chan_id": chanID, "bytes": data.count])
                    do {
                        let snapshot = try owner.runtime.handleLocalServerData(
                            chanID: chanID,
                            payload: data,
                            overlayConnected: owner.overlayConnectedProvider()
                        )
                        owner.eventSink?("\(owner.eventPrefix)_tcp_server_data_mux", ["chan_id": chanID, "bytes": data.count, "frames": snapshot.frames.count, "sent": snapshot.sent])
                        owner.muxFrameSink(snapshot.frames)
                        owner.transportEventSink?(.serverOutbound(chanID: chanID, bytes: data.count))
                    } catch {
                        owner.eventSink?("\(owner.eventPrefix)_tcp_server_data_failed", ["chan_id": chanID, "error": error.localizedDescription])
                    }
                }
                if isComplete || error != nil {
                    owner.eventSink?("\(owner.eventPrefix)_tcp_server_receive_done", ["chan_id": chanID, "is_complete": isComplete, "has_error": error != nil])
                    owner.closeServerConnection(chanID: chanID)
                    return
                }
                owner.receiveFromServerConnection(chanID: chanID)
            }
        }
    }

    private func closeServerConnection(chanID: Int) {
        cancelTCPWriteDrain(chanID: chanID)
        let connection = serverConnections.removeValue(forKey: chanID)
        pendingServerOpenFrames.removeValue(forKey: chanID)?.removeAll()
        startedServerChannels.remove(chanID)
        do {
            let snapshot = try runtime.handleLocalServerEOF(chanID: chanID, overlayConnected: overlayConnectedProvider())
            muxFrameSink(snapshot.frames)
        } catch {
            eventSink?("\(eventPrefix)_tcp_server_close_failed", ["chan_id": chanID, "error": error.localizedDescription])
        }
        if let connection {
            cancelConnection(connection)
        }
        transportEventSink?(.serverClosed(chanID: chanID))
    }

    private func handleInboundClientOpen(chanID: Int, payload: Data, counter: Int = 0) {
        let snapshot = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientOpenCore) {
            runtime.handleInboundClientOpen(chanID: chanID, payload: payload, counter: counter)
        }
        handleAdmittedClientOpen(chanID: chanID, snapshot: snapshot)
    }

    private func handleAdmittedClientOpen(chanID: Int, snapshot: ObstacleBridgeChannelMuxTcpRuntime.InboundClientOpenSnapshot) {
        let admission = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientOpenPublication) {
            () -> (ObstacleBridgeChannelMuxCodec.ServiceSpec, Bool)? in
            guard let spec = runtime.clientServiceSpec(chanID: chanID) else {
                if !snapshot.accepted {
                    eventSink?("\(eventPrefix)_tcp_client_open_rejected", ["chan_id": chanID])
                } else {
                    eventSink?("\(eventPrefix)_tcp_client_open_parse_failed", ["chan_id": chanID])
                }
                return nil
            }
            eventSink?("\(eventPrefix)_tcp_client_open_parsed", [
                "chan_id": chanID,
                "service_id": spec.svcID,
                "service_name": spec.name ?? "",
                "target_host": spec.rHost,
                "target_port": spec.rPort,
                "accepted": snapshot.accepted,
                "connect_requested": snapshot.connectRequested,
                "connected": snapshot.connected,
                "pending_count": snapshot.pendingCount,
            ])
            if snapshot.accepted {
                transportEventSink?(.clientAccepted(chanID: chanID, spec: spec, connected: snapshot.connected))
            }
            if !snapshot.accepted {
                eventSink?("\(eventPrefix)_tcp_client_open_rejected", ["chan_id": chanID])
            }
            return (spec, snapshot.accepted && snapshot.connectRequested)
        }
        guard let (spec, shouldStartConnection) = admission, shouldStartConnection else { return }
        startOutboundConnection(chanID: chanID, spec: spec)
    }

    private func handleInboundClientOpenChunk(chanID: Int, payload: Data, counter: Int) {
        guard let snapshot = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpClientOpenCore, {
            runtime.handleInboundClientOpenChunk(chanID: chanID, payload: payload, counter: counter)
        }) else {
            return
        }
        handleAdmittedClientOpen(chanID: chanID, snapshot: snapshot)
    }

    private func startOutboundConnection(chanID: Int, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) {
        guard active, clientConnections[chanID] == nil else {
            return
        }
        guard let port = NWEndpoint.Port(rawValue: UInt16(spec.rPort)) else {
            eventSink?("\(eventPrefix)_tcp_client_connect_invalid_port", ["chan_id": chanID, "port": spec.rPort])
            return
        }
        let connection = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpConnectionStart) {
            eventSink?("\(eventPrefix)_tcp_client_connect_start", [
                "chan_id": chanID,
                "service_id": spec.svcID,
                "service_name": spec.name ?? "",
                "host": spec.rHost,
                "port": spec.rPort,
            ])
            let connection = NWConnection(host: NWEndpoint.Host(spec.rHost), port: port, using: .tcp)
            clientConnections[chanID] = connection
            clientServiceSpecs[chanID] = spec
            metricSink?("client_dialed")
            connection.stateUpdateHandler = { [weak self] state in
                guard let owner = self else { return }
                owner.queue.async { owner.handleClientConnectionState(state, chanID: chanID) }
            }
            connection.start(queue: queue)
            return connection
        }
        ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpReceiveRegistration) {
            if !activateClientOnReady {
                activateClientConnection(chanID: chanID, spec: spec)
            }
            receiveFromClientConnection(chanID: chanID)
        }
        _ = connection
    }

    private func handleClientConnectionState(_ state: NWConnection.State, chanID: Int) {
        guard let spec = clientServiceSpecs[chanID] else { return }
        switch state {
        case .ready:
            eventSink?("\(eventPrefix)_tcp_client_connection_ready", [
                "chan_id": chanID,
                "host": spec.rHost,
                "port": spec.rPort,
            ])
            if activateClientOnReady {
                activateClientConnection(chanID: chanID, spec: spec)
            }
        case .failed(let error):
            eventSink?(
                "\(eventPrefix)_tcp_client_connection_failed",
                [
                    "chan_id": chanID,
                    "host": spec.rHost,
                    "port": spec.rPort,
                    "error": error.localizedDescription,
                ]
            )
            closeClientConnection(chanID: chanID)
        case .cancelled:
            closeClientConnection(chanID: chanID)
        default:
            break
        }
    }

    private func activateClientConnection(chanID: Int, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) {
        guard !activatedClientChannels.contains(chanID), clientConnections[chanID] != nil else {
            return
        }
        activatedClientChannels.insert(chanID)
        let connectSnapshot = runtime.handleClientConnected(
            chanID: chanID,
            peerAddrHost: spec.rHost,
            peerAddrPort: spec.rPort
        )
        eventSink?("\(eventPrefix)_tcp_client_activated", [
            "chan_id": chanID,
            "service_id": spec.svcID,
            "service_name": spec.name ?? "",
            "target_host": spec.rHost,
            "target_port": spec.rPort,
            "pending_flushed": connectSnapshot.flushedBuffers.count,
            "connected": connectSnapshot.connected,
        ])
        transportEventSink?(.clientConnected(chanID: chanID, localHost: connectSnapshot.localAddrHost, localPort: connectSnapshot.localAddrPort))
        if let connection = clientConnections[chanID] {
            for buffer in connectSnapshot.flushedBuffers {
                enqueueTCPWrite(connection, payload: buffer, chanID: chanID, role: .client, event: "\(eventPrefix)_tcp_client_flush_failed")
                transportEventSink?(.clientInbound(chanID: chanID, bytes: buffer.count))
            }
        }
    }

    private func receiveFromClientConnection(chanID: Int) {
        guard active, let connection = clientConnections[chanID] else {
            return
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: maxReadSize) { [weak self] data, _, isComplete, error in
            guard let owner = self else { return }
            owner.queue.async {
                guard owner.active else { return }
                if let data, !data.isEmpty {
                    owner.eventSink?("\(owner.eventPrefix)_tcp_client_data_read", ["chan_id": chanID, "bytes": data.count])
                    do {
                        if let snapshot = try owner.runtime.handleLocalClientData(
                            chanID: chanID,
                            payload: data,
                            overlayConnected: owner.overlayConnectedProvider()
                        ) {
                            owner.eventSink?("\(owner.eventPrefix)_tcp_client_data_mux", ["chan_id": chanID, "bytes": data.count, "frames": snapshot.frames.count])
                            owner.muxFrameSink(snapshot.frames)
                            owner.transportEventSink?(.clientOutbound(chanID: chanID, bytes: data.count))
                        } else {
                            owner.eventSink?("\(owner.eventPrefix)_tcp_client_data_not_sent", [
                                "chan_id": chanID,
                                "bytes": data.count,
                                "overlay_connected": owner.overlayConnectedProvider(),
                            ])
                        }
                    } catch {
                        owner.eventSink?("\(owner.eventPrefix)_tcp_client_data_failed", ["chan_id": chanID, "error": error.localizedDescription])
                    }
                }
                if isComplete || error != nil {
                    owner.closeClientConnection(chanID: chanID)
                    return
                }
                owner.receiveFromClientConnection(chanID: chanID)
            }
        }
    }

    private func closeClientConnection(chanID: Int) {
        cancelTCPWriteDrain(chanID: chanID)
        let connection = clientConnections.removeValue(forKey: chanID)
        clientServiceSpecs.removeValue(forKey: chanID)
        do {
            let snapshot = try runtime.handleLocalClientEOF(chanID: chanID, overlayConnected: overlayConnectedProvider())
            muxFrameSink(snapshot.frames)
        } catch {
            eventSink?("\(eventPrefix)_tcp_client_close_failed", ["chan_id": chanID, "error": error.localizedDescription])
        }
        if let connection {
            cancelConnection(connection)
        }
        activatedClientChannels.remove(chanID)
        transportEventSink?(.clientClosed(chanID: chanID))
    }

    private func enqueueTCPWrite(
        _ connection: NWConnection,
        payload: Data,
        chanID: Int,
        role: ConnectionRole,
        event: String
    ) {
        ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTcpWriteEnqueue) {
            guard active, connectionIsCurrent(connection, chanID: chanID, role: role) else {
                return
            }
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_channel_mux_tcp_owner_keeps_network_callbacks_on_owner_queue
            let pending = pendingTCPWrites[chanID] ?? PendingTCPWrites()
            guard pending.buffers.append(payload) else {
                self.eventSink?("\(self.eventPrefix)_tcp_write_queue_dropped", ["chan_id": chanID, "bytes": payload.count])
                return
            }
            pendingTCPWrites[chanID] = pending
            drainTCPWrites(connection, chanID: chanID, role: role, event: event)
        }
    }

    private func drainTCPWrites(_ connection: NWConnection, chanID: Int, role: ConnectionRole, event: String) {
        guard active, connectionIsCurrent(connection, chanID: chanID, role: role),
              var pending = pendingTCPWrites[chanID], !pending.isDraining,
              !pending.buffers.isEmpty else {
            return
        }
        guard let payload = pending.buffers.popFirst() else { return }
        pending.isDraining = true
        pendingTCPWrites[chanID] = pending
        connection.send(content: payload, completion: .contentProcessed { [weak self, weak connection] error in
            guard let self, let connection else { return }
            self.queue.async {
                guard self.active, self.connectionIsCurrent(connection, chanID: chanID, role: role),
                      var current = self.pendingTCPWrites[chanID] else {
                    return
                }
                current.isDraining = false
                self.pendingTCPWrites[chanID] = current
                if let error {
                    self.eventSink?(event, ["chan_id": chanID, "error": error.localizedDescription])
                    self.cancelTCPWriteDrain(chanID: chanID)
                    return
                }
                self.drainTCPWrites(connection, chanID: chanID, role: role, event: event)
            }
        })
    }

    private func cancelTCPWriteDrain(chanID: Int) {
        pendingTCPWrites.removeValue(forKey: chanID)?.buffers.removeAll()
    }

    private func connectionIsCurrent(_ connection: NWConnection, chanID: Int, role: ConnectionRole) -> Bool {
        switch role {
        case .server:
            return serverConnections[chanID] === connection
        case .client:
            return clientConnections[chanID] === connection
        }
    }

    private func cancelConnection(_ connection: NWConnection) {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }
}
