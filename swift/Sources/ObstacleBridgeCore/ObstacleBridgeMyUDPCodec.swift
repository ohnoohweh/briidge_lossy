import Dispatch
import Foundation

public enum ObstacleBridgeMyUDPCodecError: Error, Equatable { case payloadTooLarge, invalidFrame }

public struct ObstacleBridgeMyUDPDataFrame: Equatable, Sendable {
    public let counter: UInt16
    public let payload: Data
    public let transmittedNanoseconds: UInt64
    public let echoedNanoseconds: UInt64
}

public struct ObstacleBridgeMyUDPStreamChunk: Equatable, Sendable {
    public let counter: UInt16
    public let payload: Data
    public init(counter: UInt16, payload: Data) { self.counter = counter; self.payload = payload }
}

public struct ObstacleBridgeMyUDPWireFrame: Equatable, Sendable {
    public let type: UInt8
    public let payload: Data
    public let transmittedNanoseconds: UInt64
    public let echoedNanoseconds: UInt64
    public init(type: UInt8, payload: Data, transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64) {
        self.type = type; self.payload = payload; self.transmittedNanoseconds = transmittedNanoseconds; self.echoedNanoseconds = echoedNanoseconds
    }
}

public struct ObstacleBridgeMyUDPControlFrame: Equatable, Sendable {
    public let lastInOrder: UInt16
    public let highestReceived: UInt16
    public let missing: [UInt16]
    public let transmittedNanoseconds: UInt64
    public let echoedNanoseconds: UInt64
}

public struct ObstacleBridgeMyUDPAcknowledgement: Equatable, Sendable {
    public let lastInOrder: UInt16
    public let highestReceived: UInt16
    public let missing: [UInt16]
    public init(lastInOrder: UInt16, highestReceived: UInt16, missing: [UInt16]) {
        self.lastInOrder = lastInOrder
        self.highestReceived = highestReceived
        self.missing = missing
    }
}

public struct ObstacleBridgeMyUDPControlPolicyDecision: Equatable, Sendable {
    public let shouldEmit: Bool
    public let reason: String?
    public init(shouldEmit: Bool, reason: String?) {
        self.shouldEmit = shouldEmit
        self.reason = reason
    }
}

/// Pure CONTROL emission policy. Runtime owners schedule the resulting effect,
/// but cannot differ on when receiver progress or a gap requires feedback.
public enum ObstacleBridgeMyUDPControlPolicy {
    public static func inbound(
        nowNanoseconds: UInt64,
        expectedCounter: UInt16,
        missingCount: Int,
        grewMissing: Bool,
        lastSentLastInOrder: UInt16,
        lastControlSentNanoseconds: UInt64,
        establishedNanoseconds: UInt64,
        rttEstimateMilliseconds: Double
    ) -> ObstacleBridgeMyUDPControlPolicyDecision {
        if grewMissing { return .init(shouldEmit: true, reason: "inbound_grew_missing") }
        return evaluate(
            nowNanoseconds: nowNanoseconds,
            expectedCounter: expectedCounter,
            missingCount: missingCount,
            lastSentLastInOrder: lastSentLastInOrder,
            lastControlSentNanoseconds: lastControlSentNanoseconds,
            establishedNanoseconds: establishedNanoseconds,
            rttEstimateMilliseconds: rttEstimateMilliseconds,
            clearReason: "advanced_in_order",
            missingReason: "paced_with_missing",
            requiresEstablishedReference: false
        )
    }

    public static func timer(
        nowNanoseconds: UInt64,
        expectedCounter: UInt16,
        missingCount: Int,
        lastSentLastInOrder: UInt16,
        lastControlSentNanoseconds: UInt64,
        establishedNanoseconds: UInt64,
        rttEstimateMilliseconds: Double
    ) -> ObstacleBridgeMyUDPControlPolicyDecision {
        evaluate(
            nowNanoseconds: nowNanoseconds,
            expectedCounter: expectedCounter,
            missingCount: missingCount,
            lastSentLastInOrder: lastSentLastInOrder,
            lastControlSentNanoseconds: lastControlSentNanoseconds,
            establishedNanoseconds: establishedNanoseconds,
            rttEstimateMilliseconds: rttEstimateMilliseconds,
            clearReason: "timer_paced_clear_miss",
            missingReason: "timer_paced_with_missing",
            requiresEstablishedReference: true
        )
    }

    private static func evaluate(
        nowNanoseconds: UInt64,
        expectedCounter: UInt16,
        missingCount: Int,
        lastSentLastInOrder: UInt16,
        lastControlSentNanoseconds: UInt64,
        establishedNanoseconds: UInt64,
        rttEstimateMilliseconds: Double,
        clearReason: String,
        missingReason: String,
        requiresEstablishedReference: Bool
    ) -> ObstacleBridgeMyUDPControlPolicyDecision {
        let lastInOrder = expectedCounter == 1 ? 0 : expectedCounter &- 1
        let interval = controlIntervalNanoseconds(rttEstimateMilliseconds)
        if missingCount == 0 {
            guard isAhead(lastInOrder, of: lastSentLastInOrder) else { return .init(shouldEmit: false, reason: nil) }
            let reference = lastControlSentNanoseconds != 0 ? lastControlSentNanoseconds : establishedNanoseconds
            guard reference != 0 || !requiresEstablishedReference else { return .init(shouldEmit: false, reason: nil) }
            guard reference == 0 || nowNanoseconds >= reference + interval else { return .init(shouldEmit: false, reason: nil) }
            return .init(shouldEmit: true, reason: clearReason)
        }
        let elapsed = lastControlSentNanoseconds == 0 || nowNanoseconds >= lastControlSentNanoseconds + interval
        return .init(shouldEmit: elapsed, reason: elapsed ? missingReason : nil)
    }

    private static func isAhead(_ value: UInt16, of reference: UInt16) -> Bool {
        guard value != reference else { return false }
        let distance = Int(value) - Int(reference)
        let normalized = distance >= 0 ? distance : distance + Int(UInt16.max)
        return normalized < 32_768
    }
    private static func controlIntervalNanoseconds(_ rttEstimateMilliseconds: Double) -> UInt64 {
        guard rttEstimateMilliseconds > 0 else { return 0 }
        return UInt64(0.5 * rttEstimateMilliseconds * 1_000_000.0)
    }
}

public struct ObstacleBridgeMyUDPRetransmissionPlan: Equatable, Sendable {
    public let emittedCounters: [UInt16]
    public let lastRetransmissionNanoseconds: [UInt16: UInt64]
    public let sendAttempts: [UInt16: Int]
    public let peerReportedMissing: [UInt16]
    public let peerMissedCount: Int
    public let lastSendNanoseconds: UInt64
}

/// Decides which outstanding chunks may be retransmitted. The runtime owner
/// rebuilds a fresh DATA envelope and performs I/O for each emitted counter.
public enum ObstacleBridgeMyUDPRetransmissionPolicy {
    public static func plan(
        nowNanoseconds: UInt64,
        candidateCounters: [UInt16],
        availableCounters: Set<UInt16>,
        firstTransmitNanoseconds: [UInt16: UInt64],
        lastRetransmissionNanoseconds: [UInt16: UInt64],
        sendAttempts: [UInt16: Int],
        peerReportedMissing: [UInt16],
        peerMissedCount: Int,
        lastSendNanoseconds: UInt64,
        windowNanoseconds: UInt64,
        useFirstTransmitWhenNoRetransmission: Bool
    ) -> ObstacleBridgeMyUDPRetransmissionPlan {
        var updatedLastRetransmission = lastRetransmissionNanoseconds
        var updatedAttempts = sendAttempts
        var emitted: [UInt16] = []
        var seen: Set<UInt16> = []
        for counter in candidateCounters where counter != 0 && seen.insert(counter).inserted {
            guard availableCounters.contains(counter) else { continue }
            let lastRetransmission = updatedLastRetransmission[counter] ?? 0
            let firstTransmit = useFirstTransmitWhenNoRetransmission ? (firstTransmitNanoseconds[counter] ?? 0) : 0
            let anchor = lastRetransmission != 0 ? lastRetransmission : firstTransmit
            guard anchor == 0 || (nowNanoseconds >= anchor && nowNanoseconds - anchor >= windowNanoseconds) else { continue }
            emitted.append(counter)
            updatedLastRetransmission[counter] = nowNanoseconds
            updatedAttempts[counter] = (updatedAttempts[counter] ?? 0) + 1
        }
        return .init(
            emittedCounters: emitted,
            lastRetransmissionNanoseconds: updatedLastRetransmission,
            sendAttempts: updatedAttempts,
            peerReportedMissing: Array(Set(peerReportedMissing)).sorted(),
            peerMissedCount: peerMissedCount,
            lastSendNanoseconds: emitted.isEmpty ? lastSendNanoseconds : nowNanoseconds
        )
    }
}

public struct ObstacleBridgeMyUDPOutboundBatch: Equatable, Sendable {
    public let chunks: [ObstacleBridgeMyUDPStreamChunk]
    public let queuedAtNanoseconds: UInt64
    public let waitingRecordCount: Int
}

/// Bounded application-record queue for myUDP DATA batches. It deliberately
/// has no socket dependency: a runtime provides its outstanding count, emits
/// the returned chunks, and records the resulting transport effects.
/// Non-Sendable protocol state, retained by one peer engine and mutated by
/// that peer's serialized transport owner.
public final class ObstacleBridgeMyUDPSendQueue {
    public static let maximumQueuedRecords = 2_048
    public static let maximumQueuedBytes = 2 * 1_024 * 1_024
    private struct QueuedRecord: Sendable {
        var bytes: Data
        let queuedAtNanoseconds: UInt64
    }

    public let maximumInFlight: Int
    public private(set) var nextCounter: UInt16
    private var records: [QueuedRecord] = []
    private var queuedBytes = 0

    public init(nextCounter: UInt16 = 1, maximumInFlight: Int = 200) {
        self.nextCounter = nextCounter == 0 ? 1 : nextCounter
        self.maximumInFlight = max(1, min(32_767, maximumInFlight))
    }

    public var waitingRecordCount: Int { records.count }
    public var waitingRecordBytes: Int { queuedBytes }

    public func reset() {
        records.removeAll(); queuedBytes = 0
        nextCounter = 1
    }

    public func enqueue(_ payload: Data, queuedAtNanoseconds: UInt64) throws {
        let record = try ObstacleBridgeMyUDPCodec.encodeStreamRecord(payload)
        guard records.count < Self.maximumQueuedRecords,
              queuedBytes + record.count <= Self.maximumQueuedBytes else {
            throw ObstacleBridgeMyUDPCodecError.payloadTooLarge
        }
        records.append(.init(bytes: record, queuedAtNanoseconds: queuedAtNanoseconds))
        queuedBytes += record.count
    }

    /// Removes one bounded batch when there is room in the supplied flight
    /// window. `nil` means no queued work or no available counter slot.
    public func dequeueBatch(inFlightCount: Int, maximumAdditionalPayloadBytes: Int = .max) -> ObstacleBridgeMyUDPOutboundBatch? {
        let slots = maximumInFlight - max(0, inFlightCount)
        guard slots > 0, !records.isEmpty else { return nil }
        var chunks: [ObstacleBridgeMyUDPStreamChunk] = []
        var consumed: [Int] = []
        var payloadUsed = ObstacleBridgeMyUDPCodec.batchHeaderSize
        var retainedPayloadBytes = 0
        var recordIndex = 0
        var recordOffset = 0
        var counter = nextCounter
        while recordIndex < records.count && chunks.count < min(ObstacleBridgeMyUDPCodec.maximumBatchRecords, slots) {
            let budget = ObstacleBridgeMyUDPCodec.maximumBatchPayloadSize - payloadUsed - ObstacleBridgeMyUDPCodec.batchRecordLengthSize - ObstacleBridgeMyUDPCodec.chunkHeaderSize
            guard budget > 0 else { break }
            let record = records[recordIndex].bytes
            guard recordOffset < record.count else { recordIndex += 1; recordOffset = 0; continue }
            let length = min(ObstacleBridgeMyUDPCodec.maximumPayloadSize, budget, record.count - recordOffset)
            guard length > 0 else { break }
            guard retainedPayloadBytes + length <= maximumAdditionalPayloadBytes else { break }
            let start = record.index(record.startIndex, offsetBy: recordOffset)
            let end = record.index(start, offsetBy: length)
            let bytes = Data(record[start..<end])
            chunks.append(.init(counter: counter, payload: bytes))
            consumed.append(length)
            retainedPayloadBytes += length
            payloadUsed += ObstacleBridgeMyUDPCodec.batchRecordLengthSize + ObstacleBridgeMyUDPCodec.chunkHeaderSize + length
            recordOffset += length
            if recordOffset == record.count { recordIndex += 1; recordOffset = 0 }
            counter = increment(counter)
        }
        guard !chunks.isEmpty else { return nil }
        let queuedAt = records[0].queuedAtNanoseconds
        for length in consumed {
            records[0].bytes.removeFirst(length)
            queuedBytes = max(0, queuedBytes - length)
            if records[0].bytes.isEmpty { records.removeFirst() }
        }
        nextCounter = counter
        return .init(chunks: chunks, queuedAtNanoseconds: queuedAt, waitingRecordCount: records.count)
    }

    private func increment(_ value: UInt16) -> UInt16 { value == .max ? 1 : value &+ 1 }
}

public struct ObstacleBridgeMyUDPSenderFeedback: Equatable, Sendable {
    public let retainedCounters: [UInt16]
    public let peerReportedMissing: [UInt16]
    public let lastAcknowledgedByPeer: UInt16
    public let metrics: ObstacleBridgeMyUDPConfirmationMetrics
}

/// Core-owned sender bookkeeping for queued DATA chunks and cumulative CONTROL
/// feedback. Envelope construction and socket writes remain adapter effects.
/// Non-Sendable protocol state, retained by one peer engine and mutated by
/// that peer's serialized transport owner.
public final class ObstacleBridgeMyUDPSenderLedger {
    public static let maximumRetainedPayloadBytes = 2 * 1_024 * 1_024
    private let queue: ObstacleBridgeMyUDPSendQueue
    private var payloads: [UInt16: Data] = [:]
    private var retainedPayloadBytes = 0
    private var firstTransmit: [UInt16: UInt64] = [:]
    private var pathStart: [UInt16: UInt64] = [:]
    private var attempts: [UInt16: Int] = [:]
    private var lastRetransmission: [UInt16: UInt64] = [:]
    public private(set) var lastSendNanoseconds: UInt64 = 0
    public private(set) var peerReportedMissing: [UInt16] = []
    public private(set) var metrics: ObstacleBridgeMyUDPConfirmationMetrics

    public init(nextCounter: UInt16 = 1, maximumInFlight: Int = 200) {
        queue = .init(nextCounter: nextCounter, maximumInFlight: maximumInFlight)
        metrics = .init(transmitDelaySampleMilliseconds: 0, transmitDelayEstimateMilliseconds: 0, confirmedTotal: 0, firstPassTotal: 0, repeatedOnceTotal: 0, repeatedMultipleTotal: 0)
    }
    public var outstandingCounters: [UInt16] { payloads.keys.sorted() }
    public var waitingRecordCount: Int { queue.waitingRecordCount }
    public var maximumInFlight: Int { queue.maximumInFlight }
    public var nextCounter: UInt16 { queue.nextCounter }
    public var sendAttempts: [UInt16: Int] { attempts }
    public var lastRetransmissionNanoseconds: [UInt16: UInt64] { lastRetransmission }
    public func reset() {
        queue.reset(); payloads.removeAll(); retainedPayloadBytes = 0; firstTransmit.removeAll(); pathStart.removeAll()
        attempts.removeAll(); lastRetransmission.removeAll(); peerReportedMissing.removeAll()
        lastSendNanoseconds = 0
        metrics = .init(transmitDelaySampleMilliseconds: 0, transmitDelayEstimateMilliseconds: 0,
                        confirmedTotal: 0, firstPassTotal: 0, repeatedOnceTotal: 0,
                        repeatedMultipleTotal: 0)
    }
    public func enqueue(_ payload: Data, at nowNanoseconds: UInt64) throws { try queue.enqueue(payload, queuedAtNanoseconds: nowNanoseconds) }
    public func dequeueBatch(nowNanoseconds: UInt64) -> ObstacleBridgeMyUDPOutboundBatch? {
        guard let batch = queue.dequeueBatch(
            inFlightCount: payloads.count,
            maximumAdditionalPayloadBytes: max(0, Self.maximumRetainedPayloadBytes - retainedPayloadBytes)
        ) else { return nil }
        for chunk in batch.chunks {
            payloads[chunk.counter] = chunk.payload
            retainedPayloadBytes += chunk.payload.count
            firstTransmit[chunk.counter] = nowNanoseconds
            pathStart[chunk.counter] = batch.queuedAtNanoseconds
            attempts[chunk.counter] = (attempts[chunk.counter] ?? 0) + 1
        }
        lastSendNanoseconds = nowNanoseconds
        return batch
    }
    public func applyControl(lastInOrder: UInt16, highestReceived: UInt16, missing: [UInt16], nowNanoseconds: UInt64, rttEstimateMilliseconds: Double) -> ObstacleBridgeMyUDPSenderFeedback {
        let plan = ObstacleBridgeMyUDPAcknowledgementPolicy.plan(outstandingCounters: outstandingCounters, peerReportedMissing: peerReportedMissing, lastInOrder: lastInOrder, highestReceived: highestReceived, missing: missing)
        let retained = Set(plan.retainedCounters)
        metrics = ObstacleBridgeMyUDPConfirmationMetricsPolicy.finalize(confirmedCounters: Set(outstandingCounters).subtracting(retained), pathStartNanoseconds: pathStart, firstTransmitNanoseconds: firstTransmit, sendAttempts: attempts, acknowledgementNanoseconds: nowNanoseconds, rttEstimateMilliseconds: rttEstimateMilliseconds, prior: metrics)
        payloads = payloads.filter { retained.contains($0.key) }
        retainedPayloadBytes = payloads.values.reduce(0) { $0 + $1.count }
        firstTransmit = firstTransmit.filter { retained.contains($0.key) }
        pathStart = pathStart.filter { retained.contains($0.key) }
        attempts = attempts.filter { retained.contains($0.key) }
        lastRetransmission = lastRetransmission.filter { retained.contains($0.key) }
        peerReportedMissing = plan.peerReportedMissing
        return .init(retainedCounters: plan.retainedCounters, peerReportedMissing: plan.peerReportedMissing, lastAcknowledgedByPeer: plan.lastAcknowledgedByPeer, metrics: metrics)
    }
    /// Produces fresh DATA chunks for a paced retransmission.  The ledger owns
    /// counter eligibility and attempt accounting; an adapter/core peer owner
    /// only turns the returned chunks into a new wire envelope.
    public func retransmit(
        candidates: [UInt16], nowNanoseconds: UInt64, windowNanoseconds: UInt64,
        useFirstTransmitWhenNoRetransmission: Bool
    ) -> [ObstacleBridgeMyUDPStreamChunk] {
        let plan = ObstacleBridgeMyUDPRetransmissionPolicy.plan(
            nowNanoseconds: nowNanoseconds, candidateCounters: candidates,
            availableCounters: Set(payloads.keys), firstTransmitNanoseconds: firstTransmit,
            lastRetransmissionNanoseconds: lastRetransmission, sendAttempts: attempts,
            peerReportedMissing: peerReportedMissing, peerMissedCount: peerReportedMissing.count,
            lastSendNanoseconds: lastSendNanoseconds, windowNanoseconds: windowNanoseconds,
            useFirstTransmitWhenNoRetransmission: useFirstTransmitWhenNoRetransmission
        )
        lastRetransmission = plan.lastRetransmissionNanoseconds
        attempts = plan.sendAttempts
        peerReportedMissing = plan.peerReportedMissing
        lastSendNanoseconds = plan.lastSendNanoseconds
        return plan.emittedCounters.compactMap { counter in
            payloads[counter].map { .init(counter: counter, payload: $0) }
        }
    }
}

public struct ObstacleBridgeMyUDPAcknowledgementPlan: Equatable, Sendable {
    public let retainedCounters: [UInt16]
    public let peerReportedMissing: [UInt16]
    public let lastAcknowledgedByPeer: UInt16
}

/// Applies peer CONTROL feedback to outstanding local counters. Metrics and
/// transport-specific cleanup stay with the runtime owner; acknowledgement
/// range and saturation semantics are common protocol state.
public enum ObstacleBridgeMyUDPAcknowledgementPolicy {
    public static func plan(
        outstandingCounters: [UInt16],
        peerReportedMissing: [UInt16],
        lastInOrder: UInt16,
        highestReceived: UInt16,
        missing: [UInt16]
    ) -> ObstacleBridgeMyUDPAcknowledgementPlan {
        guard !(lastInOrder == 0 && highestReceived == 0 && missing.isEmpty) else {
            return .init(retainedCounters: outstandingCounters.sorted(), peerReportedMissing: Array(Set(peerReportedMissing)).sorted(), lastAcknowledgedByPeer: 0)
        }
        var retained = Set(outstandingCounters.filter { $0 != 0 })
        var reported = Set(peerReportedMissing.filter { $0 != 0 })
        let missed = Set(missing.filter { $0 != 0 })
        let acknowledged = retained.filter { ringCompare(lastInOrder, $0) >= 0 }
        retained.subtract(acknowledged)
        reported.subtract(acknowledged)

        let reference = lastInOrder == 0 ? UInt16(1) : lastInOrder
        let upperBound: UInt16
        if missing.count >= ObstacleBridgeMyUDPCodec.maximumControlMissingCount, !missing.isEmpty {
            upperBound = missing.max { forwardDistance($0, from: reference) < forwardDistance($1, from: reference) } ?? lastInOrder
        } else {
            upperBound = highestReceived
        }
        let maximumSpan = forwardDistance(upperBound, from: reference)
        let implicitlyAcknowledged = retained.filter { counter in
            let distance = forwardDistance(counter, from: reference)
            return distance > 0 && distance <= maximumSpan && !missed.contains(counter) && !reported.contains(counter)
        }
        retained.subtract(implicitlyAcknowledged)
        reported.subtract(implicitlyAcknowledged)
        reported = reported.intersection(retained)
        reported.formUnion(missed.intersection(retained))
        return .init(retainedCounters: retained.sorted(), peerReportedMissing: reported.sorted(), lastAcknowledgedByPeer: lastInOrder)
    }

    private static func ringCompare(_ lhs: UInt16, _ rhs: UInt16) -> Int {
        if lhs == rhs { return 0 }
        var delta = ((Int(lhs) - 1) - (Int(rhs) - 1)) % Int(UInt16.max)
        if delta < 0 { delta += Int(UInt16.max) }
        if delta >= 32_768 { delta -= Int(UInt16.max) }
        return delta
    }
    private static func forwardDistance(_ value: UInt16, from reference: UInt16) -> Int {
        var distance = ((Int(value) - 1) - (Int(reference) - 1)) % Int(UInt16.max)
        if distance < 0 { distance += Int(UInt16.max) }
        return distance
    }
}

public struct ObstacleBridgeMyUDPConfirmationMetrics: Equatable, Sendable {
    public let transmitDelaySampleMilliseconds: Double
    public let transmitDelayEstimateMilliseconds: Double
    public let confirmedTotal: Int
    public let firstPassTotal: Int
    public let repeatedOnceTotal: Int
    public let repeatedMultipleTotal: Int
    public init(
        transmitDelaySampleMilliseconds: Double,
        transmitDelayEstimateMilliseconds: Double,
        confirmedTotal: Int,
        firstPassTotal: Int,
        repeatedOnceTotal: Int,
        repeatedMultipleTotal: Int
    ) {
        self.transmitDelaySampleMilliseconds = transmitDelaySampleMilliseconds
        self.transmitDelayEstimateMilliseconds = transmitDelayEstimateMilliseconds
        self.confirmedTotal = confirmedTotal
        self.firstPassTotal = firstPassTotal
        self.repeatedOnceTotal = repeatedOnceTotal
        self.repeatedMultipleTotal = repeatedMultipleTotal
    }
}

/// Finalizes transport metrics for counters cumulatively acknowledged by peer
/// CONTROL feedback. The caller owns payload disposal; its timestamps and
/// attempt ledger are immutable inputs so metrics stay portable and testable.
public enum ObstacleBridgeMyUDPConfirmationMetricsPolicy {
    public static let transmitDelayEwmaAlpha = 0.125

    public static func finalize(
        confirmedCounters: Set<UInt16>,
        pathStartNanoseconds: [UInt16: UInt64],
        firstTransmitNanoseconds: [UInt16: UInt64],
        sendAttempts: [UInt16: Int],
        acknowledgementNanoseconds: UInt64,
        rttEstimateMilliseconds: Double,
        prior: ObstacleBridgeMyUDPConfirmationMetrics
    ) -> ObstacleBridgeMyUDPConfirmationMetrics {
        var sample = prior.transmitDelaySampleMilliseconds
        var estimate = prior.transmitDelayEstimateMilliseconds
        var confirmedTotal = prior.confirmedTotal
        var firstPassTotal = prior.firstPassTotal
        var repeatedOnceTotal = prior.repeatedOnceTotal
        var repeatedMultipleTotal = prior.repeatedMultipleTotal

        for counter in confirmedCounters.filter({ $0 != 0 }).sorted() {
            confirmedTotal += 1
            switch max(1, sendAttempts[counter] ?? 1) {
            case 1: firstPassTotal += 1
            case 2: repeatedOnceTotal += 1
            default: repeatedMultipleTotal += 1
            }

            let pathStart = pathStartNanoseconds[counter] ?? firstTransmitNanoseconds[counter] ?? 0
            guard pathStart > 0, acknowledgementNanoseconds > pathStart else { continue }
            let elapsed = Double(acknowledgementNanoseconds - pathStart) / 1_000_000.0
            sample = max(0, elapsed - (rttEstimateMilliseconds > 0 ? 0.5 * rttEstimateMilliseconds : 0))
            if estimate <= 0 {
                estimate = sample
            } else if estimate < sample {
                estimate = sample
            } else {
                estimate = ((1 - transmitDelayEwmaAlpha) * estimate) + (transmitDelayEwmaAlpha * sample)
            }
        }
        return .init(
            transmitDelaySampleMilliseconds: sample,
            transmitDelayEstimateMilliseconds: estimate,
            confirmedTotal: confirmedTotal,
            firstPassTotal: firstPassTotal,
            repeatedOnceTotal: repeatedOnceTotal,
            repeatedMultipleTotal: repeatedMultipleTotal
        )
    }

    public static func rebaseTransmitDelayEstimate(
        outstandingCount: Int,
        rttEstimateMilliseconds: Double,
        priorEstimateMilliseconds: Double
    ) -> Double {
        outstandingCount == 0 && rttEstimateMilliseconds > 0 ? 0.5 * rttEstimateMilliseconds : priorEstimateMilliseconds
    }
}

public struct ObstacleBridgeMyUDPHeartbeatSnapshot: Equatable, Sendable {
    public let establishedNanoseconds: UInt64
    public let lastReceivedTransmitNanoseconds: UInt64
    public let lastReceivedWallNanoseconds: UInt64
    public let lastRTTOkNanoseconds: UInt64
    public let rttSampleMilliseconds: Double
    public let rttEstimateMilliseconds: Double
    public let transmitDelayEstimateMilliseconds: Double
    public init(
        establishedNanoseconds: UInt64,
        lastReceivedTransmitNanoseconds: UInt64,
        lastReceivedWallNanoseconds: UInt64,
        lastRTTOkNanoseconds: UInt64,
        rttSampleMilliseconds: Double,
        rttEstimateMilliseconds: Double,
        transmitDelayEstimateMilliseconds: Double
    ) {
        self.establishedNanoseconds = establishedNanoseconds
        self.lastReceivedTransmitNanoseconds = lastReceivedTransmitNanoseconds
        self.lastReceivedWallNanoseconds = lastReceivedWallNanoseconds
        self.lastRTTOkNanoseconds = lastRTTOkNanoseconds
        self.rttSampleMilliseconds = rttSampleMilliseconds
        self.rttEstimateMilliseconds = rttEstimateMilliseconds
        self.transmitDelayEstimateMilliseconds = transmitDelayEstimateMilliseconds
    }
}

public enum ObstacleBridgeMyUDPHeartbeatPolicy {
    public static let connectedLossNanoseconds: UInt64 = 20_000_000_000
    public static func update(nowNanoseconds: UInt64, transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64, fromIdle: Bool, prior: ObstacleBridgeMyUDPHeartbeatSnapshot) -> ObstacleBridgeMyUDPHeartbeatSnapshot {
        guard echoedNanoseconds != 0, nowNanoseconds >= echoedNanoseconds else {
            return .init(establishedNanoseconds: prior.establishedNanoseconds, lastReceivedTransmitNanoseconds: transmittedNanoseconds, lastReceivedWallNanoseconds: nowNanoseconds, lastRTTOkNanoseconds: prior.lastRTTOkNanoseconds, rttSampleMilliseconds: prior.rttSampleMilliseconds, rttEstimateMilliseconds: prior.rttEstimateMilliseconds, transmitDelayEstimateMilliseconds: prior.transmitDelayEstimateMilliseconds)
        }
        let sample = Double(nowNanoseconds - echoedNanoseconds) / 1_000_000.0
        let estimate = prior.rttEstimateMilliseconds < sample ? sample : (0.875 * prior.rttEstimateMilliseconds + 0.125 * sample)
        return .init(establishedNanoseconds: prior.establishedNanoseconds == 0 ? nowNanoseconds : prior.establishedNanoseconds, lastReceivedTransmitNanoseconds: transmittedNanoseconds, lastReceivedWallNanoseconds: nowNanoseconds, lastRTTOkNanoseconds: nowNanoseconds, rttSampleMilliseconds: sample, rttEstimateMilliseconds: estimate, transmitDelayEstimateMilliseconds: fromIdle && estimate > 0 ? 0.5 * estimate : prior.transmitDelayEstimateMilliseconds)
    }
    public static func isConnected(nowNanoseconds: UInt64, lastRTTOkNanoseconds: UInt64) -> Bool {
        lastRTTOkNanoseconds != 0 && nowNanoseconds >= lastRTTOkNanoseconds && nowNanoseconds - lastRTTOkNanoseconds <= connectedLossNanoseconds
    }
}

/// Calculates the echoed peer timestamp carried by every outbound myUDP
/// envelope. Runtime owners retain only the last received timestamp pair.
public enum ObstacleBridgeMyUDPEchoPolicy {
    public static func echoedNanoseconds(
        nowNanoseconds: UInt64,
        lastReceivedTransmitNanoseconds: UInt64,
        lastReceivedWallNanoseconds: UInt64
    ) -> UInt64 {
        guard lastReceivedTransmitNanoseconds != 0,
              lastReceivedWallNanoseconds != 0,
              nowNanoseconds >= lastReceivedWallNanoseconds else { return 0 }
        return lastReceivedTransmitNanoseconds &+ (nowNanoseconds - lastReceivedWallNanoseconds)
    }
}

/// A non-echoed IDLE is a probe and receives one reflection when the transport
/// is writable. An echoed IDLE only updates heartbeat state.
public enum ObstacleBridgeMyUDPIdlePolicy {
    public static func shouldReflect(echoedNanoseconds: UInt64, transportWritable: Bool) -> Bool {
        echoedNanoseconds == 0 && transportWritable
    }
}

/// Ordered myUDP stream reassembly shared by datagram runtime owners. It owns
/// counter-ring ordering, duplicate suppression, missing-counter discovery,
/// and four-byte application-record buffering; adapters only submit chunks and
/// deliver completed records.
/// Non-Sendable receive state, retained by one receiver engine and mutated by
/// that peer's serialized transport owner.
public final class ObstacleBridgeMyUDPStreamReceiveState {
    public private(set) var expected: UInt16 = 1
    public private(set) var pending: [UInt16: ObstacleBridgeMyUDPStreamChunk] = [:]
    public private(set) var missing: Set<UInt16> = []
    private var pendingHighest: UInt16?
    private var streamBuffer = Data()
    /// Bytes before this offset were already delivered.  Keeping an offset
    /// avoids repeatedly shifting a `Data` buffer, while `compactStreamBuffer`
    /// prevents Foundation from retaining every consumed prefix as capacity.
    private var streamReadOffset = 0
    private var expectedRecordLength: Int?

    public init() {}

    public func reset() {
        expected = 1; pending.removeAll(); missing.removeAll(); pendingHighest = nil
        clearStreamBuffer(); expectedRecordLength = nil
    }

    public func process(_ chunk: ObstacleBridgeMyUDPStreamChunk) -> (accepted: Bool, completedRecords: [Data])? {
        guard chunk.counter != 0 else { return nil }
        let comparison = ringCompare(chunk.counter, expected)
        if comparison < 0 { return (false, []) }
        // A peer-selected counter must not materialize an unbounded missing
        // range.  The wire can report only this many missing counters, so a
        // farther packet cannot be recovered through the current ACK window.
        if comparison > 0 {
            guard forwardDistance(chunk.counter, from: expected) <= ObstacleBridgeMyUDPCodec.maximumControlMissingCount else {
                return (false, [])
            }
            enqueue(chunk)
            return (false, [])
        }

        var completed: [Data] = []
        guard appendContiguous(chunk.payload, completed: &completed) else { return nil }
        expected = increment(expected)
        while let next = pending.removeValue(forKey: expected) {
            missing.remove(expected)
            guard appendContiguous(next.payload, completed: &completed) else { return nil }
            expected = increment(expected)
        }
        if pending.isEmpty { pendingHighest = nil; missing.removeAll() } else { identifyMissing() }
        return (true, completed)
    }

    /// Receiver feedback derived from the same counter-ring state that orders
    /// application records. Transport adapters only put this value on the
    /// wire; they do not reconstruct ACK or missing-counter policy.
    public var acknowledgement: ObstacleBridgeMyUDPAcknowledgement {
        let last = expected == 1 ? 0 : decrement(expected)
        let reference = last == 0 ? UInt16(1) : last
        let candidates = pending.keys + (last == 0 ? [] : [last])
        let highest = candidates.max { forwardDistance($0, from: reference) < forwardDistance($1, from: reference) } ?? 0
        let missingCounters = missing
            .filter { counter in highest != 0 && forwardDistance(counter, from: reference) <= forwardDistance(highest, from: reference) }
            .sorted { forwardDistance($0, from: reference) < forwardDistance($1, from: reference) }
        return .init(
            lastInOrder: last,
            highestReceived: highest,
            missing: Array(missingCounters.prefix(ObstacleBridgeMyUDPCodec.maximumControlMissingCount))
        )
    }

    private func enqueue(_ chunk: ObstacleBridgeMyUDPStreamChunk) {
        guard pending[chunk.counter] == nil else { return }
        pending[chunk.counter] = chunk
        if pendingHighest == nil || ringCompare(chunk.counter, pendingHighest ?? chunk.counter) > 0 {
            let gapStart = pendingHighest.map(increment) ?? expected
            for value in counterRange(gapStart, chunk.counter) where pending[value] == nil { missing.insert(value) }
            pendingHighest = chunk.counter
        }
        missing.remove(chunk.counter)
    }

    private func appendContiguous(_ bytes: Data, completed: inout [Data]) -> Bool {
        // A partial record may retain at most its protocol-declared payload
        // plus the fixed header.  Reject instead of accumulating malformed
        // stream fragments indefinitely.
        guard unreadStreamByteCount + bytes.count <= ObstacleBridgeMyUDPCodec.maximumStreamRecordSize + ObstacleBridgeMyUDPCodec.streamRecordHeaderSize else {
            clearStreamBuffer(); expectedRecordLength = nil
            return false
        }
        streamBuffer.append(bytes)
        while true {
            if expectedRecordLength == nil {
                guard unreadStreamByteCount >= ObstacleBridgeMyUDPCodec.streamRecordHeaderSize else { return true }
                let headerEnd = streamReadOffset + ObstacleBridgeMyUDPCodec.streamRecordHeaderSize
                let header = Data(streamBuffer[streamReadOffset..<headerEnd])
                guard let length = try? ObstacleBridgeMyUDPCodec.decodeStreamRecordLength(header) else {
                    clearStreamBuffer(); return false
                }
                streamReadOffset = headerEnd
                expectedRecordLength = length
            }
            guard let length = expectedRecordLength, unreadStreamByteCount >= length else {
                compactStreamBufferIfNeeded()
                return true
            }
            let recordEnd = streamReadOffset + length
            completed.append(Data(streamBuffer[streamReadOffset..<recordEnd]))
            streamReadOffset = recordEnd; expectedRecordLength = nil
            compactStreamBufferIfNeeded()
        }
    }

    private var unreadStreamByteCount: Int { streamBuffer.count - streamReadOffset }

    /// Retain at most one record plus a small consumed prefix.  `Data` can
    /// retain backing capacity after prefix removal, which allowed a long-lived
    /// stream receiver to grow resident memory even though its logical payload
    /// count was capped.  Rebase after 32 KiB of consumption; a fully consumed
    /// record receives fresh empty storage immediately.
    private func compactStreamBufferIfNeeded() {
        guard streamReadOffset > 0 else { return }
        if streamReadOffset == streamBuffer.count {
            clearStreamBuffer()
        } else if streamReadOffset >= 32 * 1_024 {
            streamBuffer = Data(streamBuffer[streamReadOffset...])
            streamReadOffset = 0
        }
    }

    private func clearStreamBuffer() {
        streamBuffer = Data()
        streamReadOffset = 0
    }

    private func identifyMissing() {
        missing.removeAll(); pendingHighest = nil
        guard let highest = highestRing(Array(pending.keys), reference: expected) else { return }
        pendingHighest = highest
        for value in counterRange(expected, highest) where pending[value] == nil { missing.insert(value) }
    }

    private func ringCompare(_ lhs: UInt16, _ rhs: UInt16) -> Int {
        if lhs == rhs { return 0 }
        let distance = forwardDistance(lhs, from: rhs)
        return distance < 32_768 ? 1 : -1
    }
    private func increment(_ value: UInt16) -> UInt16 { value == .max ? 1 : value &+ 1 }
    private func decrement(_ value: UInt16) -> UInt16 { value == 1 ? .max : value &- 1 }
    private func forwardDistance(_ value: UInt16, from reference: UInt16) -> Int {
        let distance = Int(value) - Int(reference)
        return distance >= 0 ? distance : distance + Int(UInt16.max)
    }
    private func counterRange(_ start: UInt16, _ end: UInt16) -> [UInt16] {
        guard start != end else { return [] }
        var result: [UInt16] = [], cursor = start
        while cursor != end { result.append(cursor); cursor = increment(cursor) }
        return result
    }
    private func highestRing(_ values: [UInt16], reference: UInt16) -> UInt16? {
        values.max { (Int($0) - Int(reference) + 65_536) & 0xffff < (Int($1) - Int(reference) + 65_536) & 0xffff }
    }
}

public struct ObstacleBridgeMyUDPInboundDataResult: Equatable, Sendable {
    public let completedRecords: [Data]
    public let acknowledgement: ObstacleBridgeMyUDPAcknowledgement
    public let controlReasons: [String]
    public let heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot
}

public struct ObstacleBridgeMyUDPInboundIdleResult: Equatable, Sendable {
    public let shouldReflect: Bool
    public let heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot
}

/// Peer-scoped receive-side myUDP runtime. It composes ordered stream state,
/// RTT/liveness, and CONTROL pacing. Socket owners submit decoded chunks and
/// execute the resulting delivery and outbound-control effects.
/// Non-Sendable receive state, retained by one peer engine. Its public effects
/// and snapshots are immutable Sendable values for transport owners.
public final class ObstacleBridgeMyUDPReceiverEngine {
    // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeCryptoTests
    // Receiver state is shared by foreground sends/timer ticks and the Linux
    // readiness callback.  Keep the portable engine safe even when an adapter
    // accidentally reaches it from more than one owner queue.
    private let stateLock = NSRecursiveLock()
    public private(set) var receiveState = ObstacleBridgeMyUDPStreamReceiveState()
    public private(set) var heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot
    public private(set) var lastSentLastInOrder: UInt16
    public private(set) var lastControlSentNanoseconds: UInt64

    public init(
        heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot = .init(
            establishedNanoseconds: 0, lastReceivedTransmitNanoseconds: 0,
            lastReceivedWallNanoseconds: 0, lastRTTOkNanoseconds: 0,
            rttSampleMilliseconds: 0, rttEstimateMilliseconds: 0,
            transmitDelayEstimateMilliseconds: 0
        ),
        lastSentLastInOrder: UInt16 = 0,
        lastControlSentNanoseconds: UInt64 = 0
    ) {
        self.heartbeat = heartbeat
        self.lastSentLastInOrder = lastSentLastInOrder
        self.lastControlSentNanoseconds = lastControlSentNanoseconds
    }

    public func reset() {
        receiveState.reset()
        heartbeat = .init(establishedNanoseconds: 0, lastReceivedTransmitNanoseconds: 0,
                          lastReceivedWallNanoseconds: 0, lastRTTOkNanoseconds: 0,
                          rttSampleMilliseconds: 0, rttEstimateMilliseconds: 0,
                          transmitDelayEstimateMilliseconds: 0)
        lastSentLastInOrder = 0
        lastControlSentNanoseconds = 0
    }

    public func processData(
        chunks: [ObstacleBridgeMyUDPStreamChunk],
        nowNanoseconds: UInt64,
        transmittedNanoseconds: UInt64,
        echoedNanoseconds: UInt64,
        transportWritable: Bool
    ) -> ObstacleBridgeMyUDPInboundDataResult? {
        stateLock.lock(); defer { stateLock.unlock() }
        heartbeat = ObstacleBridgeMyUDPHeartbeatPolicy.update(
            nowNanoseconds: nowNanoseconds, transmittedNanoseconds: transmittedNanoseconds,
            echoedNanoseconds: echoedNanoseconds, fromIdle: false, prior: heartbeat
        )
        var records: [Data] = []
        var gapFilled = false
        var grewMissing = false
        for chunk in chunks {
            if receiveState.missing.contains(chunk.counter) { gapFilled = true }
            let missingBefore = receiveState.missing.count
            guard let result = receiveState.process(chunk) else {
                receiveState.reset()
                return nil
            }
            grewMissing = grewMissing || receiveState.missing.count > missingBefore
            records.append(contentsOf: result.completedRecords)
        }
        var reasons: [String] = []
        if gapFilled && transportWritable { reasons.append("gap_filled_ack") }
        let decision = ObstacleBridgeMyUDPControlPolicy.inbound(
            nowNanoseconds: nowNanoseconds, expectedCounter: receiveState.expected,
            missingCount: receiveState.missing.count, grewMissing: grewMissing,
            lastSentLastInOrder: lastSentLastInOrder,
            lastControlSentNanoseconds: lastControlSentNanoseconds,
            establishedNanoseconds: heartbeat.establishedNanoseconds,
            rttEstimateMilliseconds: heartbeat.rttEstimateMilliseconds
        )
        if transportWritable, decision.shouldEmit, let reason = decision.reason { reasons.append(reason) }
        return .init(completedRecords: records, acknowledgement: receiveState.acknowledgement,
                     controlReasons: reasons, heartbeat: heartbeat)
    }

    public func processIdle(
        nowNanoseconds: UInt64,
        transmittedNanoseconds: UInt64,
        echoedNanoseconds: UInt64,
        transportWritable: Bool
    ) -> ObstacleBridgeMyUDPInboundIdleResult {
        stateLock.lock(); defer { stateLock.unlock() }
        heartbeat = ObstacleBridgeMyUDPHeartbeatPolicy.update(
            nowNanoseconds: nowNanoseconds, transmittedNanoseconds: transmittedNanoseconds,
            echoedNanoseconds: echoedNanoseconds, fromIdle: true, prior: heartbeat
        )
        return .init(
            shouldReflect: ObstacleBridgeMyUDPIdlePolicy.shouldReflect(
                echoedNanoseconds: echoedNanoseconds, transportWritable: transportWritable
            ),
            heartbeat: heartbeat
        )
    }

    public func updateHeartbeat(
        nowNanoseconds: UInt64,
        transmittedNanoseconds: UInt64,
        echoedNanoseconds: UInt64,
        fromIdle: Bool
    ) {
        stateLock.lock(); defer { stateLock.unlock() }
        heartbeat = ObstacleBridgeMyUDPHeartbeatPolicy.update(
            nowNanoseconds: nowNanoseconds, transmittedNanoseconds: transmittedNanoseconds,
            echoedNanoseconds: echoedNanoseconds, fromIdle: fromIdle, prior: heartbeat
        )
    }

    public func replaceHeartbeat(_ heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot) {
        stateLock.lock(); defer { stateLock.unlock() }
        self.heartbeat = heartbeat
    }

    public func controlTimer(nowNanoseconds: UInt64, transportWritable: Bool) -> ObstacleBridgeMyUDPControlPolicyDecision {
        stateLock.lock(); defer { stateLock.unlock() }
        let decision = ObstacleBridgeMyUDPControlPolicy.timer(
            nowNanoseconds: nowNanoseconds, expectedCounter: receiveState.expected,
            missingCount: receiveState.missing.count, lastSentLastInOrder: lastSentLastInOrder,
            lastControlSentNanoseconds: lastControlSentNanoseconds,
            establishedNanoseconds: heartbeat.establishedNanoseconds,
            rttEstimateMilliseconds: heartbeat.rttEstimateMilliseconds
        )
        if transportWritable, decision.shouldEmit { noteControlSent(nowNanoseconds: nowNanoseconds) }
        return transportWritable ? decision : .init(shouldEmit: false, reason: nil)
    }

    public func noteControlSent(nowNanoseconds: UInt64) {
        stateLock.lock(); defer { stateLock.unlock() }
        lastControlSentNanoseconds = nowNanoseconds
        lastSentLastInOrder = receiveState.expected == 1 ? 0 : receiveState.expected &- 1
    }

    public func updateControlTracking(lastSentLastInOrder: UInt16, lastControlSentNanoseconds: UInt64) {
        stateLock.lock(); defer { stateLock.unlock() }
        self.lastSentLastInOrder = lastSentLastInOrder
        self.lastControlSentNanoseconds = lastControlSentNanoseconds
    }

    public func buildControlDatagram(nowNanoseconds: UInt64) throws -> Data {
        stateLock.lock(); defer { stateLock.unlock() }
        let acknowledgement = receiveState.acknowledgement
        defer { noteControlSent(nowNanoseconds: nowNanoseconds) }
        return try ObstacleBridgeMyUDPCodec.encodeControl(
            lastInOrder: acknowledgement.lastInOrder, highestReceived: acknowledgement.highestReceived,
            missing: acknowledgement.missing, transmittedNanoseconds: nowNanoseconds,
            echoedNanoseconds: ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(
                nowNanoseconds: nowNanoseconds,
                lastReceivedTransmitNanoseconds: heartbeat.lastReceivedTransmitNanoseconds,
                lastReceivedWallNanoseconds: heartbeat.lastReceivedWallNanoseconds
            )
        )
    }
}

/// Socket-independent myUDP peer state. Adapters submit application records,
/// wire frames, timer ticks, and epoch resets; they only execute emitted wire
/// effects and deliver completed records.
/// Non-Sendable peer protocol state, confined to the serialized owner for one
/// transport peer. It publishes only immutable Sendable effects and snapshots.
public final class ObstacleBridgeMyUDPPeerEngine {
    public static let defaultIdleIntervalNanoseconds: UInt64 = 1_000_000_000
    /// Mirrors the Python peer's bounded unconfirmed retransmission sweep.
    /// A CONTROL packet can name every one of its 713 representable missing
    /// counters; recovery must not turn that feedback into one unbounded
    /// datagram burst.
    public static let retransmissionSweepBatchSize = 32
    public struct Metrics: Equatable, Sendable {
        public let outstandingCount: Int
        public let queuedRecordCount: Int
        public let peerMissingCount: Int
        public let rttEstimateMilliseconds: Double
        public let connected: Bool
        public let confirmation: ObstacleBridgeMyUDPConfirmationMetrics
        public let lastAcknowledgedByPeer: UInt16
    }
    public struct Effect: Equatable, Sendable {
        public let outboundDatagrams: [Data]
        /// Counters assigned to DATA chunks emitted by this transition, in
        /// wire order. Adapters use this only for compatibility-facing
        /// reporting and never allocate or interpret counters themselves.
        public let outboundDataCounters: [UInt16]
        public let deliveredRecords: [Data]
        public let nextControlDeadlineNanoseconds: UInt64?
    }
    /// Read-only protocol state for adapter-admin snapshots.  It deliberately
    /// exposes values, never mutable tables, so an adapter cannot resume
    /// counter, acknowledgement, or retransmission ownership.
    public struct Snapshot: Sendable {
        public let outstandingCounters: [UInt16]
        public let waitingRecordCount: Int
        public let maximumInFlight: Int
        public let nextCounter: UInt16
        public let peerReportedMissing: [UInt16]
        public let sendAttempts: [UInt16: Int]
        public let lastRetransmissionNanoseconds: [UInt16: UInt64]
        public let lastSendNanoseconds: UInt64
        public let confirmation: ObstacleBridgeMyUDPConfirmationMetrics
        public let lastAcknowledgedByPeer: UInt16
        public let heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot
        public let expectedCounter: UInt16
        public let pendingCounters: [UInt16]
        public let missingCounters: [UInt16]
        public let lastSentLastInOrder: UInt16
        public let lastControlSentNanoseconds: UInt64
    }

    private let sender: ObstacleBridgeMyUDPSenderLedger
    private let receiver: ObstacleBridgeMyUDPReceiverEngine
    private var lastIdleSentNanoseconds: UInt64 = 0
    private let pendingDeliveredRecords = ObstacleBridgeBoundedDataFIFO(limits: .init(
        maximumItems: 512,
        maximumBytes: 2 * 1_024 * 1_024,
        maximumAge: 60,
        overflowPolicy: .dropNewest
    ))
    private var lastAcknowledgedByPeer: UInt16 = 0
    private var reportedMissingSweepPending: [UInt16] = []
    private var unconfirmedSweepPending: [UInt16] = []

    public init(
        nextCounter: UInt16 = 1,
        maximumInFlight: Int = 200,
        heartbeat: ObstacleBridgeMyUDPHeartbeatSnapshot = .init(
            establishedNanoseconds: 0, lastReceivedTransmitNanoseconds: 0,
            lastReceivedWallNanoseconds: 0, lastRTTOkNanoseconds: 0,
            rttSampleMilliseconds: 0, rttEstimateMilliseconds: 0,
            transmitDelayEstimateMilliseconds: 0
        ),
        lastSentLastInOrder: UInt16 = 0,
        lastControlSentNanoseconds: UInt64 = 0
    ) {
        sender = .init(nextCounter: nextCounter, maximumInFlight: maximumInFlight)
        receiver = .init(
            heartbeat: heartbeat,
            lastSentLastInOrder: lastSentLastInOrder,
            lastControlSentNanoseconds: lastControlSentNanoseconds
        )
    }

    public func resetEpoch() { sender.reset(); receiver.reset(); lastIdleSentNanoseconds = 0; pendingDeliveredRecords.removeAll(); lastAcknowledgedByPeer = 0; reportedMissingSweepPending.removeAll(); unconfirmedSweepPending.removeAll() }
    public func takeDeliveredRecord() -> Data? { pendingDeliveredRecords.popFirst() }

    public func enqueueApplicationRecord(_ record: Data, nowNanoseconds: UInt64) throws {
        try sender.enqueue(record, at: nowNanoseconds)
    }

    public func metrics(nowNanoseconds: UInt64) -> Metrics {
        .init(outstandingCount: sender.outstandingCounters.count, queuedRecordCount: sender.waitingRecordCount, peerMissingCount: sender.peerReportedMissing.count, rttEstimateMilliseconds: receiver.heartbeat.rttEstimateMilliseconds, connected: ObstacleBridgeMyUDPHeartbeatPolicy.isConnected(nowNanoseconds: nowNanoseconds, lastRTTOkNanoseconds: receiver.heartbeat.lastRTTOkNanoseconds), confirmation: sender.metrics, lastAcknowledgedByPeer: lastAcknowledgedByPeer)
    }

    public func snapshot() -> Snapshot {
        .init(
            outstandingCounters: sender.outstandingCounters,
            waitingRecordCount: sender.waitingRecordCount,
            maximumInFlight: sender.maximumInFlight,
            nextCounter: sender.nextCounter,
            peerReportedMissing: sender.peerReportedMissing,
            sendAttempts: sender.sendAttempts,
            lastRetransmissionNanoseconds: sender.lastRetransmissionNanoseconds,
            lastSendNanoseconds: sender.lastSendNanoseconds,
            confirmation: sender.metrics,
            lastAcknowledgedByPeer: lastAcknowledgedByPeer,
            heartbeat: receiver.heartbeat,
            expectedCounter: receiver.receiveState.expected,
            pendingCounters: receiver.receiveState.pending.keys.sorted(),
            missingCounters: receiver.receiveState.missing.sorted(),
            lastSentLastInOrder: receiver.lastSentLastInOrder,
            lastControlSentNanoseconds: receiver.lastControlSentNanoseconds
        )
    }

    public func controlTimer(nowNanoseconds: UInt64, transportWritable: Bool) -> ObstacleBridgeMyUDPControlPolicyDecision {
        receiver.controlTimer(nowNanoseconds: nowNanoseconds, transportWritable: transportWritable)
    }

    public func buildControlDatagram(nowNanoseconds: UInt64) throws -> Data {
        try receiver.buildControlDatagram(nowNanoseconds: nowNanoseconds)
    }

    public func updateControlTracking(lastSentLastInOrder: UInt16, lastControlSentNanoseconds: UInt64) {
        receiver.updateControlTracking(lastSentLastInOrder: lastSentLastInOrder, lastControlSentNanoseconds: lastControlSentNanoseconds)
    }

    public func noteControlSent(nowNanoseconds: UInt64) { receiver.noteControlSent(nowNanoseconds: nowNanoseconds) }

    public func flush(nowNanoseconds: UInt64) throws -> Effect {
        let echo = ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(nowNanoseconds: nowNanoseconds, lastReceivedTransmitNanoseconds: receiver.heartbeat.lastReceivedTransmitNanoseconds, lastReceivedWallNanoseconds: receiver.heartbeat.lastReceivedWallNanoseconds)
        var datagrams: [Data] = [], counters: [UInt16] = []
        while let batch = sender.dequeueBatch(nowNanoseconds: nowNanoseconds) {
            datagrams.append(try ObstacleBridgeMyUDPCodec.encodeData(chunks: batch.chunks, transmittedNanoseconds: nowNanoseconds, echoedNanoseconds: echo))
            counters.append(contentsOf: batch.chunks.map(\.counter))
        }
        return .init(outboundDatagrams: datagrams, outboundDataCounters: counters, deliveredRecords: [], nextControlDeadlineNanoseconds: nil)
    }

    public func tick(nowNanoseconds: UInt64, retransmissionWindowNanoseconds: UInt64? = nil, idleIntervalNanoseconds: UInt64 = defaultIdleIntervalNanoseconds) throws -> Effect {
        let idleDeadline = nowNanoseconds.addingReportingOverflow(idleIntervalNanoseconds).overflow ? UInt64.max : nowNanoseconds + idleIntervalNanoseconds
        let retransmission = try retransmit(nowNanoseconds: nowNanoseconds, retransmissionWindowNanoseconds: retransmissionWindowNanoseconds)
        let chunks = retransmission.outboundDataCounters
        let echo = ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(nowNanoseconds: nowNanoseconds, lastReceivedTransmitNanoseconds: receiver.heartbeat.lastReceivedTransmitNanoseconds, lastReceivedWallNanoseconds: receiver.heartbeat.lastReceivedWallNanoseconds)
        var datagrams: [Data] = []
        if receiver.controlTimer(nowNanoseconds: nowNanoseconds, transportWritable: true).shouldEmit { datagrams.append(try receiver.buildControlDatagram(nowNanoseconds: nowNanoseconds)) }
        if chunks.isEmpty, idleIntervalNanoseconds != .max, (lastIdleSentNanoseconds == 0 || (nowNanoseconds >= lastIdleSentNanoseconds && nowNanoseconds - lastIdleSentNanoseconds >= idleIntervalNanoseconds)) {
            datagrams.append(try ObstacleBridgeMyUDPCodec.encodeWire(type: ObstacleBridgeMyUDPCodec.idleType, payload: Data(), transmittedNanoseconds: nowNanoseconds, echoedNanoseconds: echo))
            lastIdleSentNanoseconds = nowNanoseconds
        }
        datagrams.append(contentsOf: retransmission.outboundDatagrams)
        return .init(outboundDatagrams: datagrams, outboundDataCounters: chunks, deliveredRecords: [], nextControlDeadlineNanoseconds: idleDeadline)
    }

    /// Runs only the two Python retransmission sweeps.  Timer adapters that
    /// schedule CONTROL separately use this to avoid duplicating CONTROL/IDLE
    /// effects while still delegating all loss policy to Core.
    public func retransmit(nowNanoseconds: UInt64, retransmissionWindowNanoseconds: UInt64? = nil) throws -> Effect {
        let reportedWindow = retransmissionWindowNanoseconds ?? retransmissionWindow(rttEstimateMilliseconds: receiver.heartbeat.rttEstimateMilliseconds, multiplier: 1)
        let unconfirmedWindow = retransmissionWindowNanoseconds ?? retransmissionWindow(rttEstimateMilliseconds: receiver.heartbeat.rttEstimateMilliseconds, multiplier: 1.5)
        // Persistent reported loss must not starve timeout recovery. The latter
        // carries new SecureLink rekey/control frames that may be required to
        // clear the reported-loss state itself, so reserve half of this timer
        // turn whenever both policies have outstanding work.
        let reserveForUnconfirmed = !sender.peerReportedMissing.isEmpty && !sender.outstandingCounters.isEmpty
            ? Self.retransmissionSweepBatchSize / 2 : 0
        let reportedStarted = DispatchTime.now().uptimeNanoseconds
        let reported = sender.retransmit(candidates: nextReportedMissingSweepCandidates(limit: Self.retransmissionSweepBatchSize - reserveForUnconfirmed), nowNanoseconds: nowNanoseconds, windowNanoseconds: reportedWindow, useFirstTransmitWhenNoRetransmission: true)
        ObstacleBridgeRuntimeMetrics.shared.record(.retransmitReportedMissing, durationNS: DispatchTime.now().uptimeNanoseconds &- reportedStarted)
        let unconfirmedStarted = DispatchTime.now().uptimeNanoseconds
        // A timer callback owns one recovery budget across both policies. The
        // reservation above keeps either recovery class from starving the
        // other while preventing two bounded sweeps becoming a 64-record
        // burst.
        let unconfirmedBudget = max(0, Self.retransmissionSweepBatchSize - reported.count)
        let unconfirmed = sender.retransmit(candidates: nextUnconfirmedSweepCandidates(limit: unconfirmedBudget), nowNanoseconds: nowNanoseconds, windowNanoseconds: unconfirmedWindow, useFirstTransmitWhenNoRetransmission: true)
        ObstacleBridgeRuntimeMetrics.shared.record(.retransmitUnconfirmed, durationNS: DispatchTime.now().uptimeNanoseconds &- unconfirmedStarted)
        let chunks = reported + unconfirmed
        let echo = ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(nowNanoseconds: nowNanoseconds, lastReceivedTransmitNanoseconds: receiver.heartbeat.lastReceivedTransmitNanoseconds, lastReceivedWallNanoseconds: receiver.heartbeat.lastReceivedWallNanoseconds)
        guard !chunks.isEmpty else { return .init(outboundDatagrams: [], outboundDataCounters: [], deliveredRecords: [], nextControlDeadlineNanoseconds: nil) }
        return .init(outboundDatagrams: try encodeDataDatagrams(chunks, transmittedNanoseconds: nowNanoseconds, echoedNanoseconds: echo), outboundDataCounters: chunks.map(\.counter), deliveredRecords: [], nextControlDeadlineNanoseconds: nil)
    }

    public func receiveWire(_ wire: Data, nowNanoseconds: UInt64, transportWritable: Bool = true) throws -> Effect {
        // This scope deliberately starts before parsing and ends before any
        // transport write.  It is therefore one uninterrupted, CPU-only
        // myUDP receive operation: readiness/recv waiting and outbound I/O
        // are outside it.
        let started = DispatchTime.now().uptimeNanoseconds
        var category: ObstacleBridgeRuntimeMetrics.Category = .overlayReceive
        defer {
            ObstacleBridgeRuntimeMetrics.shared.record(
                category,
                durationNS: DispatchTime.now().uptimeNanoseconds &- started
            )
        }
        let frame = try ObstacleBridgeMyUDPCodec.decodeWire(wire)
        switch frame.type {
        case ObstacleBridgeMyUDPCodec.dataType:
            category = .overlayReceiveData
            let data = try ObstacleBridgeMyUDPCodec.decodeDataChunks(wire)
            guard let inbound = receiver.processData(chunks: data.chunks, nowNanoseconds: nowNanoseconds, transmittedNanoseconds: data.transmittedNanoseconds, echoedNanoseconds: data.echoedNanoseconds, transportWritable: transportWritable) else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
            for record in inbound.completedRecords { _ = pendingDeliveredRecords.append(record) }
            let control = inbound.controlReasons.isEmpty ? [] : [try receiver.buildControlDatagram(nowNanoseconds: nowNanoseconds)]
            return .init(outboundDatagrams: control, outboundDataCounters: [], deliveredRecords: inbound.completedRecords, nextControlDeadlineNanoseconds: nil)
        case ObstacleBridgeMyUDPCodec.controlType:
            category = .overlayReceiveControl
            let control = try ObstacleBridgeMyUDPCodec.decodeControl(wire)
            receiver.updateHeartbeat(nowNanoseconds: nowNanoseconds, transmittedNanoseconds: control.transmittedNanoseconds, echoedNanoseconds: control.echoedNanoseconds, fromIdle: false)
            let feedback = sender.applyControl(lastInOrder: control.lastInOrder, highestReceived: control.highestReceived, missing: control.missing, nowNanoseconds: nowNanoseconds, rttEstimateMilliseconds: receiver.heartbeat.rttEstimateMilliseconds)
            lastAcknowledgedByPeer = feedback.lastAcknowledgedByPeer
            // CONTROL feedback is latency-sensitive, so start recovery
            // immediately, but only with one bounded batch. The remaining
            // counters are retained by the sender ledger and drained by the
            // periodic reported-missing sweep below.
            let immediateCandidates = Array(sender.peerReportedMissing.prefix(Self.retransmissionSweepBatchSize))
            // Mirror the Python owner's pending tail: the immediate batch has
            // already been offered to the ledger, so a timer sweep must start
            // with the remaining reported losses rather than retrying that
            // same head before the tail has had a chance to run.
            reportedMissingSweepPending = Array(sender.peerReportedMissing.dropFirst(immediateCandidates.count))
            let chunks = sender.retransmit(candidates: immediateCandidates, nowNanoseconds: nowNanoseconds, windowNanoseconds: retransmissionWindow(rttEstimateMilliseconds: receiver.heartbeat.rttEstimateMilliseconds, multiplier: 1), useFirstTransmitWhenNoRetransmission: false)
            let echo = ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(nowNanoseconds: nowNanoseconds, lastReceivedTransmitNanoseconds: receiver.heartbeat.lastReceivedTransmitNanoseconds, lastReceivedWallNanoseconds: receiver.heartbeat.lastReceivedWallNanoseconds)
            let retransmission = try encodeDataDatagrams(chunks, transmittedNanoseconds: nowNanoseconds, echoedNanoseconds: echo)
            let queued = try flush(nowNanoseconds: nowNanoseconds)
            return .init(outboundDatagrams: retransmission + queued.outboundDatagrams, outboundDataCounters: chunks.map(\.counter) + queued.outboundDataCounters, deliveredRecords: [], nextControlDeadlineNanoseconds: nil)
        case ObstacleBridgeMyUDPCodec.idleType:
            category = .overlayReceiveIdle
            let idle = receiver.processIdle(nowNanoseconds: nowNanoseconds, transmittedNanoseconds: frame.transmittedNanoseconds, echoedNanoseconds: frame.echoedNanoseconds, transportWritable: transportWritable)
            let reply = idle.shouldReflect ? [try ObstacleBridgeMyUDPCodec.encodeWire(type: ObstacleBridgeMyUDPCodec.idleType, payload: Data(), transmittedNanoseconds: nowNanoseconds, echoedNanoseconds: frame.transmittedNanoseconds)] : []
            return .init(outboundDatagrams: reply, outboundDataCounters: [], deliveredRecords: [], nextControlDeadlineNanoseconds: nil)
        default: throw ObstacleBridgeMyUDPCodecError.invalidFrame
        }
    }

    private func retransmissionWindow(rttEstimateMilliseconds: Double, multiplier: Double) -> UInt64 {
        max(1, UInt64(max(0, rttEstimateMilliseconds) * 1_000_000 * multiplier))
    }

    private func nextReportedMissingSweepCandidates(limit: Int = retransmissionSweepBatchSize) -> [UInt16] {
        let outstanding = Set(sender.outstandingCounters)
        reportedMissingSweepPending.removeAll { !outstanding.contains($0) || !sender.peerReportedMissing.contains($0) }
        if reportedMissingSweepPending.isEmpty {
            reportedMissingSweepPending = sender.peerReportedMissing.filter { outstanding.contains($0) }
        }
        let count = min(max(0, limit), reportedMissingSweepPending.count)
        let candidates = Array(reportedMissingSweepPending.prefix(count))
        reportedMissingSweepPending.removeFirst(count)
        return candidates
    }

    private func nextUnconfirmedSweepCandidates(limit: Int = retransmissionSweepBatchSize) -> [UInt16] {
        // Reported loss has its own bounded lane.  The unconfirmed lane must
        // select distinct outstanding counters so persistent loss cannot use
        // both quotas and starve fresh SecureLink rekey/control records.
        let reportedMissing = Set(sender.peerReportedMissing)
        let outstanding = sender.outstandingCounters.filter { !reportedMissing.contains($0) }
        let outstandingSet = Set(outstanding)
        unconfirmedSweepPending.removeAll { !outstandingSet.contains($0) }
        if unconfirmedSweepPending.isEmpty {
            unconfirmedSweepPending = outstanding
        }
        let count = min(max(0, limit), unconfirmedSweepPending.count)
        let candidates = Array(unconfirmedSweepPending.prefix(count))
        unconfirmedSweepPending.removeFirst(count)
        return candidates
    }

    /// CONTROL can name up to 713 missing chunks, while one DATA_BATCH admits
    /// at most 64 chunks and a bounded payload. Preserve the retransmission
    /// order while emitting as many fresh DATA envelopes as the wire requires.
    private func encodeDataDatagrams(
        _ chunks: [ObstacleBridgeMyUDPStreamChunk],
        transmittedNanoseconds: UInt64,
        echoedNanoseconds: UInt64
    ) throws -> [Data] {
        guard !chunks.isEmpty else { return [] }
        var datagrams: [Data] = []
        var batch: [ObstacleBridgeMyUDPStreamChunk] = []
        var payloadUsed = ObstacleBridgeMyUDPCodec.batchHeaderSize

        func appendBatch() throws {
            guard !batch.isEmpty else { return }
            datagrams.append(try ObstacleBridgeMyUDPCodec.encodeData(
                chunks: batch,
                transmittedNanoseconds: transmittedNanoseconds,
                echoedNanoseconds: echoedNanoseconds
            ))
            batch.removeAll(keepingCapacity: true)
            payloadUsed = ObstacleBridgeMyUDPCodec.batchHeaderSize
        }

        for chunk in chunks {
            let recordSize = ObstacleBridgeMyUDPCodec.batchRecordLengthSize
                + ObstacleBridgeMyUDPCodec.chunkHeaderSize + chunk.payload.count
            guard recordSize + ObstacleBridgeMyUDPCodec.batchHeaderSize <= ObstacleBridgeMyUDPCodec.maximumBatchPayloadSize else {
                throw ObstacleBridgeMyUDPCodecError.payloadTooLarge
            }
            if batch.count == ObstacleBridgeMyUDPCodec.maximumBatchRecords
                || payloadUsed + recordSize > ObstacleBridgeMyUDPCodec.maximumBatchPayloadSize {
                try appendBatch()
            }
            batch.append(chunk)
            payloadUsed += recordSize
        }
        try appendBatch()
        return datagrams
    }
}

/// Socket-independent owner for listener-side myUDP peer state. Datagram
/// adapters choose the peer identity and execute effects; this registry keeps
/// epochs, queues, and receive state isolated from one another.
public enum ObstacleBridgeMyUDPPeerRegistryError: Error, Equatable, Sendable {
    case staleEpoch
}

/// Non-Sendable listener protocol state, confined to its serialized datagram
/// owner. It returns immutable effects rather than sharing peer state.
public final class ObstacleBridgeMyUDPPeerRegistry {
    public struct PeerKey: Hashable, Sendable { public let identity: String; public let epoch: UInt64; public init(identity: String, epoch: UInt64) { self.identity = identity; self.epoch = epoch } }
    private var peers: [PeerKey: ObstacleBridgeMyUDPPeerEngine] = [:]
    private var lastActivityNanoseconds: [PeerKey: UInt64] = [:]
    private var selectedEpochs: [String: UInt64] = [:]
    public init() {}
    public func admit(_ key: PeerKey, maximumInFlight: Int = 200) -> ObstacleBridgeMyUDPPeerEngine { if let peer = peers[key] { return peer }; let peer = ObstacleBridgeMyUDPPeerEngine(maximumInFlight: maximumInFlight); peers[key] = peer; return peer }
    public func touch(_ key: PeerKey, nowNanoseconds: UInt64) { guard peers[key] != nil else { return }; lastActivityNanoseconds[key] = nowNanoseconds }
    /// Installs a monotonically newer admission epoch. Delayed datagrams from
    /// an older epoch are rejected and cannot resurrect its peer engine.
    @discardableResult public func selectEpoch(identity: String, epoch: UInt64) -> Bool {
        if let selected = selectedEpochs[identity] {
            guard epoch >= selected else { return false }
            if epoch > selected { withdraw(identity: identity, exceptEpoch: epoch) }
        }
        selectedEpochs[identity] = epoch
        return true
    }
    public func receiveWire(_ wire: Data, from key: PeerKey, nowNanoseconds: UInt64, maximumInFlight: Int = 200, transportWritable: Bool = true) throws -> ObstacleBridgeMyUDPPeerEngine.Effect {
        guard selectEpoch(identity: key.identity, epoch: key.epoch) else { throw ObstacleBridgeMyUDPPeerRegistryError.staleEpoch }
        let peer = admit(key, maximumInFlight: maximumInFlight)
        touch(key, nowNanoseconds: nowNanoseconds)
        return try peer.receiveWire(wire, nowNanoseconds: nowNanoseconds, transportWritable: transportWritable)
    }
    public func tick(_ key: PeerKey, nowNanoseconds: UInt64, retransmissionWindowNanoseconds: UInt64? = nil, idleIntervalNanoseconds: UInt64 = ObstacleBridgeMyUDPPeerEngine.defaultIdleIntervalNanoseconds) throws -> ObstacleBridgeMyUDPPeerEngine.Effect? {
        guard let peer = peers[key] else { return nil }
        return try peer.tick(nowNanoseconds: nowNanoseconds, retransmissionWindowNanoseconds: retransmissionWindowNanoseconds, idleIntervalNanoseconds: idleIntervalNanoseconds)
    }
    public func expire(nowNanoseconds: UInt64, idleTimeoutNanoseconds: UInt64) -> [PeerKey] { let expired = peers.keys.filter { key in guard let last = lastActivityNanoseconds[key], nowNanoseconds >= last else { return false }; return nowNanoseconds - last >= idleTimeoutNanoseconds }; expired.forEach(withdraw); return expired }
    public func withdraw(_ key: PeerKey) {
        peers.removeValue(forKey: key)
        lastActivityNanoseconds.removeValue(forKey: key)
        if selectedEpochs[key.identity] == key.epoch { selectedEpochs.removeValue(forKey: key.identity) }
    }
    public func withdraw(identity: String, exceptEpoch: UInt64? = nil) {
        peers.keys.filter { $0.identity == identity && $0.epoch != exceptEpoch }.forEach(withdraw)
        if let exceptEpoch { selectedEpochs[identity] = exceptEpoch }
        else { selectedEpochs.removeValue(forKey: identity) }
    }
    public var activeKeys: Set<PeerKey> { Set(peers.keys) }
}

/// myudp v2 framing shared with Python. DATA batches carry a reliable byte
/// stream; upper-layer messages are length-prefixed records in that stream.
public enum ObstacleBridgeMyUDPCodec {
    public static let protocolHeaderSize = 19
    public static let streamRecordHeaderSize = 4
    public static let maximumStreamRecordSize = Int(UInt16.max)
    public static let batchHeaderSize = 2
    public static let batchRecordLengthSize = 2
    public static let chunkHeaderSize = 4
    public static let maximumBatchRecords = 64
    public static let maximumPayloadSize = 1425
    public static let maximumBatchPayloadSize = 1433
    public static let controlFixedPayloadSize = 6
    /// CONTROL's missing-counter list is bounded by the myudp wire payload,
    /// not the DATA_BATCH record-count limit.
    public static let maximumControlMissingCount = (maximumBatchPayloadSize - controlFixedPayloadSize) / 2
    public static let dataType: UInt8 = 1
    public static let controlType: UInt8 = 2
    public static let idleType: UInt8 = 0

    public static func encodeStreamRecord(_ payload: Data) throws -> Data {
        guard payload.count <= maximumStreamRecordSize else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
        var writer = ObstacleBridgeBinaryWriter(capacity: payload.count + streamRecordHeaderSize)
        writer.append(UInt32(payload.count)); writer.append(payload)
        return writer.encoded
    }

    public static func decodeStreamRecordLength(_ header: Data) throws -> Int {
        do {
            var reader = ObstacleBridgeBinaryReader(header)
            let length = Int(try reader.readUInt32())
            guard reader.isAtEnd, length <= maximumStreamRecordSize else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
            return length
        } catch { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
    }

    public static func encodeData(payload: Data, counter: UInt16, transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64 = 0) throws -> Data {
        try encodeData(chunks: [.init(counter: counter, payload: payload)], transmittedNanoseconds: transmittedNanoseconds, echoedNanoseconds: echoedNanoseconds)
    }

    public static func encodeData(chunks: [ObstacleBridgeMyUDPStreamChunk], transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64 = 0) throws -> Data {
        try encodeWire(type: dataType, payload: encodeDataBatchPayload(chunks), transmittedNanoseconds: transmittedNanoseconds, echoedNanoseconds: echoedNanoseconds)
    }

    public static func encodeDataBatchPayload(_ chunks: [ObstacleBridgeMyUDPStreamChunk]) throws -> Data {
        guard !chunks.isEmpty, chunks.count <= maximumBatchRecords else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
        var batch = ObstacleBridgeBinaryWriter(capacity: maximumBatchPayloadSize)
        batch.append(UInt8(1)); batch.append(UInt8(chunks.count))
        for chunk in chunks {
            guard chunk.counter != 0, !chunk.payload.isEmpty, chunk.payload.count <= maximumPayloadSize else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
            batch.append(UInt16(chunk.payload.count + 4)); batch.append(chunk.counter)
            batch.append(UInt16(chunk.payload.count)); batch.append(chunk.payload)
        }
        guard batch.encoded.count <= maximumBatchPayloadSize else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
        return batch.encoded
    }

    public static func encodeControl(lastInOrder: UInt16, highestReceived: UInt16, missing: [UInt16] = [], transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64 = 0) throws -> Data {
        guard missing.count <= maximumControlMissingCount else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
        var payload = ObstacleBridgeBinaryWriter(capacity: controlFixedPayloadSize + missing.count * 2)
        payload.append(lastInOrder); payload.append(highestReceived); payload.append(UInt16(missing.count))
        for counter in missing { payload.append(counter) }
        return try encodeWire(type: controlType, payload: payload.encoded, transmittedNanoseconds: transmittedNanoseconds, echoedNanoseconds: echoedNanoseconds)
    }

    public static func decodeControl(_ wire: Data) throws -> ObstacleBridgeMyUDPControlFrame {
        do {
            let frame = try decodeWire(wire)
            guard frame.type == controlType else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
            var reader = ObstacleBridgeBinaryReader(frame.payload)
            let lastInOrder = try reader.readUInt16()
            let highestReceived = try reader.readUInt16()
            let count = Int(try reader.readUInt16())
            guard count <= maximumControlMissingCount else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
            let missing = try (0..<count).map { _ in try reader.readUInt16() }
            guard reader.isAtEnd else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
            return .init(lastInOrder: lastInOrder, highestReceived: highestReceived, missing: missing, transmittedNanoseconds: frame.transmittedNanoseconds, echoedNanoseconds: frame.echoedNanoseconds)
        } catch { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
    }

    public static func decodeWire(_ wire: Data) throws -> ObstacleBridgeMyUDPWireFrame {
        do {
            var reader = ObstacleBridgeBinaryReader(wire)
            let type = try reader.readUInt8(), bodyLength = Int(try reader.readUInt16())
            let transmittedNanoseconds = try reader.readUInt64(), echoedNanoseconds = try reader.readUInt64()
            let payload = try reader.readData(count: bodyLength)
            // Python consumes only the declared myUDP frame and leaves any
            // outer-envelope remainder with its caller.  A UDP adapter may
            // already have separated that outer framing; accepting it here
            // preserves the same declared-frame contract on Linux.
            return .init(type: type, payload: payload, transmittedNanoseconds: transmittedNanoseconds, echoedNanoseconds: echoedNanoseconds)
        } catch { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
    }

    public static func decodeDataChunks(_ wire: Data) throws -> (chunks: [ObstacleBridgeMyUDPStreamChunk], transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64) {
        let frame = try decodeWire(wire)
        guard frame.type == dataType else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        return (try decodeDataBatchPayload(frame.payload), frame.transmittedNanoseconds, frame.echoedNanoseconds)
    }

    public static func decodeDataBatchPayload(_ payload: Data) throws -> [ObstacleBridgeMyUDPStreamChunk] {
        guard payload.count >= 2, payload[0] == 1 else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        let count = Int(payload[1])
        guard count > 0, count <= maximumBatchRecords else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        var reader = ObstacleBridgeBinaryReader(Data(payload.dropFirst(2)))
        var chunks: [ObstacleBridgeMyUDPStreamChunk] = []
        for _ in 0..<count {
            do {
                let recordLength = Int(try reader.readUInt16())
                guard recordLength >= 5 else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
                let counter = try reader.readUInt16(), payloadLength = Int(try reader.readUInt16())
                guard counter != 0, payloadLength > 0, payloadLength <= maximumPayloadSize, recordLength == payloadLength + 4 else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
                chunks.append(.init(counter: counter, payload: try reader.readData(count: payloadLength)))
            } catch { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        }
        guard reader.isAtEnd else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        return chunks
    }

    /// Compatibility helper for callers that deliberately use a single DATA
    /// record. Production transport code uses `decodeDataChunks`.
    public static func decodeData(_ wire: Data) throws -> ObstacleBridgeMyUDPDataFrame {
        let decoded = try decodeDataChunks(wire)
        guard decoded.chunks.count == 1 else { throw ObstacleBridgeMyUDPCodecError.invalidFrame }
        let chunk = decoded.chunks[0]
        return .init(counter: chunk.counter, payload: chunk.payload, transmittedNanoseconds: decoded.transmittedNanoseconds, echoedNanoseconds: decoded.echoedNanoseconds)
    }

    public static func encodeWire(type: UInt8, payload: Data, transmittedNanoseconds: UInt64, echoedNanoseconds: UInt64) throws -> Data {
        guard payload.count <= maximumBatchPayloadSize else { throw ObstacleBridgeMyUDPCodecError.payloadTooLarge }
        var writer = ObstacleBridgeBinaryWriter(capacity: protocolHeaderSize + payload.count)
        writer.append(type); writer.append(UInt16(payload.count)); writer.append(transmittedNanoseconds); writer.append(echoedNanoseconds); writer.append(payload)
        return writer.encoded
    }
}
