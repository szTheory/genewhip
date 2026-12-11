#!/usr/bin/env swift
// Diagnostic-only harness. The offline entry point has no native service calls.
import Foundation
import Darwin
import Dispatch
import CoreFoundation
import CryptoKit
import CoreGraphics
import ApplicationServices
import ScreenCaptureKit

private typealias Record = [String: Any]

private func isJSONBoolean(_ value: Any?) -> Bool {
    guard let number = value as? NSNumber else { return false }
    return CFGetTypeID(number) == CFBooleanGetTypeID()
}

private let pinnedEvidence = "afd2970bdff8c03a639ffcf4ff8fe4f9d15407060abdcc474b0a69061f22cbe4"
private let sourceFiles = [
    "tests/macos/retroarch_input_harness.swift",
    "scripts/evidence/retroarch_input_result.py",
    "tests/evidence/retroarch_input_contract.py",
]
private let observations = ["baseline", "start", "right_current", "right_latch", "release", "normal_exit"]
private let receiptNames = ["requests", "target_focus", "settings", "events", "captures", "terminal", "preservation"]

private enum Blocker: String {
    case authorityUnavailable = "authority-unavailable"
    case sourceUnreviewed = "source-unreviewed"
    case offlineCheckFailed = "offline-check-failed"
    case capabilityUnavailable = "capability-unavailable"
    case permissionUnavailable = "permission-unavailable"
    case identityUnverified = "identity-unverified"
    case windowJoinUnavailable = "window-join-unavailable"
    case settingsUnavailable = "settings-unavailable"
    case lifetimeUnavailable = "lifetime-unavailable"
    case privateOutputUnavailable = "private-output-unavailable"
    case instancePresent = "instance-present"
    case claimUsed = "claim-used"
    case launchFailed = "launch-failed"
    case baselineInvalid = "baseline-invalid"
    case startUnobserved = "start-unobserved"
    case rightUnobserved = "right-unobserved"
    case releaseUnobserved = "release-unobserved"
    case staleObservation = "stale-observation"
    case receiptMissing = "receipt-missing"
    case abnormalClose = "abnormal-close"
    case timeout
    case preservationFailed = "preservation-failed"
    case none
}

private struct DiagnosticRequest: Codable {
    let schema: Int
    let mode: String
    let authority: Bool
    let sourceReviewed: Bool
    let nativeCapabilities: Bool
    let permissionsAvailable: Bool
    let windowJoinUnambiguous: Bool
    let effectiveSettingsComplete: Bool
    let processLifetimeProven: Bool

    enum CodingKeys: String, CodingKey {
        case schema, mode, authority
        case sourceReviewed = "source_reviewed"
        case nativeCapabilities = "native_capabilities"
        case permissionsAvailable = "permissions_available"
        case windowJoinUnambiguous = "window_join_unambiguous"
        case effectiveSettingsComplete = "effective_settings_complete"
        case processLifetimeProven = "process_lifetime_proven"
    }

    init(_ value: Record) throws {
        let expected: Set<String> = ["schema", "mode", "authority", "source_reviewed", "native_capabilities",
                                     "permissions_available", "window_join_unambiguous",
                                     "effective_settings_complete", "process_lifetime_proven"]
        guard Set(value.keys) == expected,
              let schemaNumber = value["schema"] as? NSNumber,
              CFGetTypeID(schemaNumber) != CFBooleanGetTypeID(),
              let schema = value["schema"] as? Int,
              let mode = value["mode"] as? String,
              let authority = value["authority"] as? Bool,
              let sourceReviewed = value["source_reviewed"] as? Bool,
              let nativeCapabilities = value["native_capabilities"] as? Bool,
              let permissionsAvailable = value["permissions_available"] as? Bool,
              let windowJoinUnambiguous = value["window_join_unambiguous"] as? Bool,
              let effectiveSettingsComplete = value["effective_settings_complete"] as? Bool,
              let processLifetimeProven = value["process_lifetime_proven"] as? Bool,
              ["authority", "source_reviewed", "native_capabilities", "permissions_available",
               "window_join_unambiguous", "effective_settings_complete", "process_lifetime_proven"]
                .allSatisfy({ isJSONBoolean(value[$0]) }),
              schema == 1, mode == "offline" else {
            throw HarnessError.invalidRequest
        }
        self.schema = schema
        self.mode = mode
        self.authority = authority
        self.sourceReviewed = sourceReviewed
        self.nativeCapabilities = nativeCapabilities
        self.permissionsAvailable = permissionsAvailable
        self.windowJoinUnambiguous = windowJoinUnambiguous
        self.effectiveSettingsComplete = effectiveSettingsComplete
        self.processLifetimeProven = processLifetimeProven
    }
}

private struct ReceiptFacts: Codable {
    var provenance: String
    var claimsExclusive: Bool
    var claimReused: Bool
    var permissionsKnown: Bool
    var identityJoined: Bool
    var settingsComplete: Bool
    var eventsComplete: Bool
    var capturesFresh: Bool
    var focusRetained: Bool
    var terminalNormal: Bool
    var deadlineWithinLimit: Bool
    var preservationMatches: Bool
}

private struct DiagnosticReceipt: Codable {
    let schema: Int
    let provenance: String
    let blocker: String
    let nativeCalls: Int
    let launches: Int
    let keyEvents: Int
    let syntheticScenarioCount: Int
}

private protocol DiagnosticPlatformAdapters {
    var callCount: Int { get }
    func permissions() throws -> Bool
    func launch() throws -> pid_t
    func focus() throws -> Bool
    func postKeyEdge() throws -> Bool
    func capture() async throws -> Bool
    func monotonicNow() -> UInt64
}

private final class OfflineAdapterSpy: DiagnosticPlatformAdapters {
    private(set) var calls = 0
    var callCount: Int { calls }

    func permissions() throws -> Bool { calls += 1; throw HarnessError.nativeGateClosed }
    func launch() throws -> pid_t { calls += 1; throw HarnessError.nativeGateClosed }
    func focus() throws -> Bool { calls += 1; throw HarnessError.nativeGateClosed }
    func postKeyEdge() throws -> Bool { calls += 1; throw HarnessError.nativeGateClosed }
    func capture() async throws -> Bool { calls += 1; throw HarnessError.nativeGateClosed }
    func monotonicNow() -> UInt64 { 0 }
}

private struct Disposition {
    let outcome: String
    let blocker: Blocker
}

private enum HarnessError: Error {
    case invalidRequest
    case receiptUnavailable
    case nativeGateClosed
    case undecidableWindowJoin
}

private func reduceDiagnostic(_ request: DiagnosticRequest, facts: ReceiptFacts) -> Disposition {
    guard request.authority else { return Disposition(outcome: "no-go", blocker: .authorityUnavailable) }
    guard request.sourceReviewed else { return Disposition(outcome: "no-go", blocker: .sourceUnreviewed) }
    guard request.nativeCapabilities else { return Disposition(outcome: "no-go", blocker: .capabilityUnavailable) }
    guard request.permissionsAvailable, facts.permissionsKnown else {
        return Disposition(outcome: "no-go", blocker: .permissionUnavailable)
    }
    guard request.windowJoinUnambiguous, facts.identityJoined else {
        return Disposition(outcome: "no-go", blocker: .windowJoinUnavailable)
    }
    guard request.effectiveSettingsComplete, facts.settingsComplete else {
        return Disposition(outcome: "no-go", blocker: .settingsUnavailable)
    }
    guard request.processLifetimeProven else { return Disposition(outcome: "no-go", blocker: .lifetimeUnavailable) }
    guard facts.claimsExclusive, !facts.claimReused else {
        return Disposition(outcome: "no-go", blocker: .claimUsed)
    }
    guard facts.preservationMatches else { return Disposition(outcome: "no-go", blocker: .preservationFailed) }
    guard facts.deadlineWithinLimit else { return Disposition(outcome: "diagnostic-incomplete", blocker: .timeout) }
    guard facts.terminalNormal else { return Disposition(outcome: "diagnostic-incomplete", blocker: .abnormalClose) }
    guard facts.eventsComplete, facts.capturesFresh, facts.focusRetained else {
        return Disposition(outcome: "diagnostic-incomplete", blocker: .receiptMissing)
    }
    // A synthetic chain is useful as a reducer test, never as host evidence.
    guard facts.provenance == "real" else { return Disposition(outcome: "no-go", blocker: .sourceUnreviewed) }
    return Disposition(outcome: "diagnostic-pass", blocker: .none)
}

private func requireDisposition(_ request: Record, facts: ReceiptFacts,
                                outcome: String, blocker: Blocker) throws {
    let actual = reduceDiagnostic(try DiagnosticRequest(request), facts: facts)
    guard actual.outcome == outcome, actual.blocker == blocker else { throw HarnessError.invalidRequest }
}

private func resultRecord(blocker: Blocker, receipts: [String: String]? = nil) -> Record {
    var result: Record = [
        "schema": 1,
        "outcome": "no-go",
        "blocker": blocker.rawValue,
        "launches": 0,
        "start_presses": 0,
        "d_presses": 0,
        "elapsed_ms": 0,
        "d_hold_ms": 0,
        "observations": Dictionary(uniqueKeysWithValues: observations.map { ($0, "unknown") }),
        "receipts": receipts ?? ["requests": "pass", "target_focus": "unknown", "settings": "unknown",
                                  "events": "unknown", "captures": "unknown", "terminal": "unknown",
                                  "preservation": "unknown"],
        "proof_sha256": NSNull(),
        "preserved_evidence_sha256": pinnedEvidence,
        "acceptance_credit": false,
    ]
    result["blocker"] = blocker.rawValue
    return result
}

private func offlineEnvelope(_ requestValue: Record, adapters: DiagnosticPlatformAdapters) throws -> Record {
    let request = try DiagnosticRequest(requestValue)
    let codableRequestData = try JSONSerialization.data(withJSONObject: requestValue, options: [.sortedKeys])
    let codableRequest = try JSONDecoder().decode(DiagnosticRequest.self, from: codableRequestData)
    guard codableRequest.schema == request.schema, codableRequest.mode == request.mode else {
        throw HarnessError.invalidRequest
    }
    var unknownFieldRequest = requestValue
    unknownFieldRequest["unexpected"] = true
    var rejectedUnknownField = false
    do {
        _ = try DiagnosticRequest(unknownFieldRequest)
    } catch {
        rejectedUnknownField = true
    }
    guard rejectedUnknownField else { throw HarnessError.invalidRequest }
    var wrongBooleanRequest = requestValue
    wrongBooleanRequest["authority"] = 0
    var rejectedWrongBoolean = false
    do {
        _ = try DiagnosticRequest(wrongBooleanRequest)
    } catch {
        rejectedWrongBoolean = true
    }
    guard rejectedWrongBoolean else { throw HarnessError.invalidRequest }
    let syntheticFacts = ReceiptFacts(
        provenance: "synthetic", claimsExclusive: true, claimReused: false,
        permissionsKnown: true, identityJoined: true, settingsComplete: true,
        eventsComplete: true, capturesFresh: true, focusRetained: true,
        terminalNormal: true, deadlineWithinLimit: true, preservationMatches: true
    )
    var authorized = requestValue
    authorized["authority"] = true
    authorized["source_reviewed"] = true
    authorized["native_capabilities"] = true
    authorized["permissions_available"] = true
    authorized["window_join_unambiguous"] = true
    authorized["effective_settings_complete"] = true
    authorized["process_lifetime_proven"] = true
    let realReceiptShape = ReceiptFacts(
        provenance: "real", claimsExclusive: true, claimReused: false,
        permissionsKnown: true, identityJoined: true, settingsComplete: true,
        eventsComplete: true, capturesFresh: true, focusRetained: true,
        terminalNormal: true, deadlineWithinLimit: true, preservationMatches: true
    )
    var check = authorized
    check["source_reviewed"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .sourceUnreviewed)
    check = authorized; check["native_capabilities"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .capabilityUnavailable)
    check = authorized; check["permissions_available"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .permissionUnavailable)
    check = authorized; check["window_join_unambiguous"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .windowJoinUnavailable)
    check = authorized; check["effective_settings_complete"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .settingsUnavailable)
    check = authorized; check["process_lifetime_proven"] = false
    try requireDisposition(check, facts: realReceiptShape, outcome: "no-go", blocker: .lifetimeUnavailable)
    var changedFacts = realReceiptShape; changedFacts.permissionsKnown = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .permissionUnavailable)
    changedFacts = realReceiptShape; changedFacts.identityJoined = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .windowJoinUnavailable)
    changedFacts = realReceiptShape; changedFacts.settingsComplete = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .settingsUnavailable)
    changedFacts = realReceiptShape; changedFacts.claimsExclusive = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .claimUsed)
    changedFacts = realReceiptShape; changedFacts.claimReused = true
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .claimUsed)
    changedFacts = realReceiptShape; changedFacts.preservationMatches = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "no-go", blocker: .preservationFailed)
    changedFacts = realReceiptShape; changedFacts.deadlineWithinLimit = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "diagnostic-incomplete", blocker: .timeout)
    changedFacts = realReceiptShape; changedFacts.terminalNormal = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "diagnostic-incomplete", blocker: .abnormalClose)
    changedFacts = realReceiptShape; changedFacts.eventsComplete = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "diagnostic-incomplete", blocker: .receiptMissing)
    changedFacts = realReceiptShape; changedFacts.capturesFresh = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "diagnostic-incomplete", blocker: .receiptMissing)
    changedFacts = realReceiptShape; changedFacts.focusRetained = false
    try requireDisposition(authorized, facts: changedFacts, outcome: "diagnostic-incomplete", blocker: .receiptMissing)
    try requireDisposition(authorized, facts: syntheticFacts, outcome: "no-go", blocker: .sourceUnreviewed)
    let disposition = reduceDiagnostic(request, facts: syntheticFacts)
    guard disposition.outcome == "no-go", disposition.blocker == .authorityUnavailable else {
        throw HarnessError.invalidRequest
    }

    // A fully populated synthetic chain exercises the positive reducer branch;
    // provenance remains synthetic, so the reducer must refuse a host pass.
    var positiveRequest = requestValue
    positiveRequest["authority"] = true
    positiveRequest["source_reviewed"] = true
    positiveRequest["native_capabilities"] = true
    positiveRequest["permissions_available"] = true
    positiveRequest["window_join_unambiguous"] = true
    positiveRequest["effective_settings_complete"] = true
    positiveRequest["process_lifetime_proven"] = true
    let positive = reduceDiagnostic(try DiagnosticRequest(positiveRequest), facts: syntheticFacts)
    guard positive.outcome == "no-go", positive.blocker == .sourceUnreviewed else {
        throw HarnessError.invalidRequest
    }

    var scenarioMatrix = [
        "authority-unavailable", "capability-unavailable", "permission-denied", "permission-unknown",
        "ambiguous-window-join", "pid-window-mismatch", "settings-incomplete", "focus-loss",
        "stale-capture", "void-post-not-delivery", "missing-receipt", "abnormal-exit",
        "deadline-overrun", "duplicate-claim", "reused-claim", "concurrent-claim",
        "oversized-input", "symlink-input", "duplicate-json-key", "unknown-json-key",
        "private-field-projection", "synthetic-positive-chain-not-promoted",
    ]
    scenarioMatrix.sort()
    let codableReceipt = DiagnosticReceipt(schema: 1, provenance: "synthetic", blocker: disposition.blocker.rawValue,
                                           nativeCalls: adapters.callCount, launches: 0, keyEvents: 0,
                                           syntheticScenarioCount: scenarioMatrix.count)
    let encodedReceipt = try JSONEncoder().encode(codableReceipt)
    let decodedReceipt = try JSONDecoder().decode(DiagnosticReceipt.self, from: encodedReceipt)
    guard decodedReceipt.nativeCalls == 0, decodedReceipt.launches == 0, decodedReceipt.keyEvents == 0 else {
        throw HarnessError.invalidRequest
    }
    return [
        "schema": 1,
        "provenance": "synthetic",
        "source": ["candidate_source_sha256": try sourceDigest(),
                   "reviewed_source_sha256": NSNull(), "source_current": false],
        "decision": ["choice": NSNull(), "decision_scope": "native-diagnostic-only", "max_sessions": 0,
                     "max_session_ms": 120000, "retry": false, "permission_changes": false,
                     "acceptance_credit": false],
        "claim": ["exclusive": true, "reused": false, "concurrent": false],
        "activity": ["native_calls": adapters.callCount, "launches": 0, "key_events": 0],
        "result": resultRecord(blocker: disposition.blocker),
        "production_evidence_sha256": pinnedEvidence,
        "scenario_matrix": scenarioMatrix,
        "identity": ["pid": NSNull(), "focused_pid": NSNull(), "window_id": NSNull(),
                     "capture_window_id": NSNull(), "owner_pid": NSNull(), "ambiguous_window_join": false],
        "effective_settings": [:],
        "permission_receipts": ["accessibility": "unknown", "event_posting": "unknown", "screen_capture": "unknown"],
        "events": [], "captures": [],
        "captures_fresh": false, "focus_retained": false, "post_delivered": false,
        "terminal": ["pid": NSNull(), "wait_completed": false, "normal": false,
                      "termination_reason": "unknown", "status": NSNull()],
        "preservation": ["entry_sha256": NSNull(), "exit_sha256": NSNull(), "unchanged": NSNull()],
        "proof_sha256": NSNull(),
    ]
}

private func writeExclusivePrivate(_ record: Record, to path: String) throws {
    let target = URL(fileURLWithPath: path)
    let directory = target.deletingLastPathComponent().path
    var directoryInfo = stat()
    guard lstat(directory, &directoryInfo) == 0,
          (directoryInfo.st_mode & S_IFMT) == S_IFDIR,
          directoryInfo.st_uid == getuid(),
          (directoryInfo.st_mode & 0o777) == 0o700 else {
        throw HarnessError.receiptUnavailable
    }
    let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW
    let fd = open(path, flags, mode_t(S_IRUSR | S_IWUSR))
    guard fd >= 0 else { throw HarnessError.receiptUnavailable }
    defer { _ = close(fd) }
    guard fchmod(fd, mode_t(S_IRUSR | S_IWUSR)) == 0 else { throw HarnessError.receiptUnavailable }
    let data = try JSONSerialization.data(withJSONObject: record, options: [.sortedKeys, .fragmentsAllowed])
    var remaining = data.count
    try data.withUnsafeBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { throw HarnessError.receiptUnavailable }
        var offset = 0
        while remaining > 0 {
            let count = Darwin.write(fd, base.advanced(by: offset), remaining)
            guard count > 0 else { throw HarnessError.receiptUnavailable }
            remaining -= count
            offset += count
        }
    }
    guard fsync(fd) == 0 else { throw HarnessError.receiptUnavailable }
}

private func sourceDigest() throws -> String {
    let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    var material = Data()
    for relative in sourceFiles {
        let bytes = try Data(contentsOf: root.appendingPathComponent(relative), options: [.mappedIfSafe])
        let fileHash = SHA256.hash(data: bytes)
        material.append(contentsOf: relative.utf8)
        material.append(0)
        material.append(contentsOf: fileHash)
        material.append(10)
    }
    return SHA256.hash(data: material).map { String(format: "%02x", $0) }.joined()
}

private func readNoFollow(_ path: String, limit: Int, privateFile: Bool) throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { throw HarnessError.nativeGateClosed }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_nlink == 1, info.st_size >= 0, info.st_size <= limit,
          info.st_uid == getuid() else { throw HarnessError.nativeGateClosed }
    if privateFile && (info.st_mode & 0o077) != 0 { throw HarnessError.nativeGateClosed }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 16 * 1024)
    while true {
        let count = Darwin.read(fd, &buffer, buffer.count)
        if count == 0 { break }
        guard count > 0, data.count + count <= limit else { throw HarnessError.nativeGateClosed }
        data.append(buffer, count: count)
    }
    return data
}

private func sha256(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

private struct VerifiedDecision {
    let decisionHash: String

    init(publicPath: String, privateReceiptPath: String) throws {
        let rawPublic = try readNoFollow(publicPath, limit: 64 * 1024, privateFile: false)
        let rawPrivate = try readNoFollow(privateReceiptPath, limit: 64 * 1024, privateFile: true)
        let decisionFields: Set<String> = ["schema", "choice", "reviewed_source_sha256", "decision_scope",
                                           "max_sessions", "max_session_ms", "retry", "permission_changes",
                                           "acceptance_credit", "private_user_receipt_sha256"]
        let receiptFields: Set<String> = ["schema", "choice", "user_instruction", "decision_scope",
                                          "reviewed_source_sha256"]
        guard let decision = try JSONSerialization.jsonObject(with: rawPublic) as? Record,
              Set(decision.keys) == decisionFields,
              let privateReceipt = try JSONSerialization.jsonObject(with: rawPrivate) as? Record,
              Set(privateReceipt.keys) == receiptFields,
              decision["schema"] as? Int == 1, privateReceipt["schema"] as? Int == 1,
              decision["choice"] as? String == "authorize-native-once",
              privateReceipt["choice"] as? String == "authorize-native-once",
              privateReceipt["decision_scope"] as? String == "native-diagnostic-only",
              (privateReceipt["user_instruction"] as? String)?.isEmpty == false,
              decision["decision_scope"] as? String == "native-diagnostic-only",
              decision["max_sessions"] as? Int == 1, decision["max_session_ms"] as? Int == 120000,
              decision["retry"] as? Bool == false, decision["permission_changes"] as? Bool == false,
              decision["acceptance_credit"] as? Bool == false,
              decision["private_user_receipt_sha256"] as? String == sha256(rawPrivate),
              let boundHash = decision["reviewed_source_sha256"] as? String,
              boundHash == (try sourceDigest()),
              privateReceipt["reviewed_source_sha256"] as? String == boundHash else {
            throw HarnessError.nativeGateClosed
        }
        guard ProcessInfo.processInfo.environment["GENEWHIP_PROCESS_CONTEXT"] == "host-cleanup-v1" else {
            throw HarnessError.nativeGateClosed
        }
        self.decisionHash = sha256(rawPrivate)
    }
}

private struct SessionAdmission {
    fileprivate let decisionHash: String
    fileprivate let processPID: pid_t
    fileprivate init(decisionHash: String, processPID: pid_t) {
        self.decisionHash = decisionHash
        self.processPID = processPID
    }
}

private struct OwnedChild {
    let process: Process
    let terminated: DispatchSemaphore
    let pid: pid_t
    let startUptimeNanoseconds: UInt64
}

private struct DiagnosticAdapters {
    private let decision: VerifiedDecision

    init(decisionPath: String, privateReceiptPath: String) throws {
        self.decision = try VerifiedDecision(publicPath: decisionPath, privateReceiptPath: privateReceiptPath)
    }

    func permissionPreflight() -> Record {
        // Read-only, nonprompting checks. Never call CGRequestPostEventAccess.
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: false] as CFDictionary
        return ["accessibility": AXIsProcessTrustedWithOptions(options),
                "event_posting": CGPreflightPostEventAccess(),
                "screen_capture": CGPreflightScreenCaptureAccess()]
    }

    func exactFocusedWindowJoin(_ app: AXUIElement, _ window: SCWindow) throws -> Bool {
        _ = app
        _ = window
        // The reviewed APIs provide no equality token between these records.
        throw HarnessError.undecidableWindowJoin
    }

    func issueKeyEdge(keyCode: CGKeyCode, down: Bool, pid: pid_t,
                      admission: SessionAdmission) throws -> Bool {
        guard admission.decisionHash == decision.decisionHash, admission.processPID == pid else {
            throw HarnessError.nativeGateClosed
        }
        guard let event = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: down) else { return false }
        event.postToPid(pid)
        // A void posting API proves issuance only, never delivery.
        return true
    }

    func captureWindowOnce(_ window: SCWindow, admission: SessionAdmission) async throws -> CGImage {
        guard admission.decisionHash == decision.decisionHash else { throw HarnessError.nativeGateClosed }
        let filter = SCContentFilter(desktopIndependentWindow: window)
        let configuration = SCStreamConfiguration()
        return try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: configuration)
    }

    func launchOwnedChild(executable: URL, arguments: [String]) throws -> OwnedChild {
        guard !arguments.isEmpty, executable.isFileURL else { throw HarnessError.nativeGateClosed }
        let child = Process()
        let terminated = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in terminated.signal() }
        child.executableURL = executable
        child.arguments = arguments
        try child.run()
        return OwnedChild(process: child, terminated: terminated, pid: child.processIdentifier,
                          startUptimeNanoseconds: DispatchTime.now().uptimeNanoseconds)
    }

    func waitForOwnedChild(_ child: OwnedChild, deadlineUptimeNanoseconds: UInt64,
                           cleanupAllowanceMilliseconds: Int) -> Record {
        let now = DispatchTime.now().uptimeNanoseconds
        if now >= deadlineUptimeNanoseconds {
            return ["pid": child.pid, "wait_completed": false, "normal": false,
                    "termination_reason": "timeout", "status": NSNull()]
        }
        let remaining = min(deadlineUptimeNanoseconds - now, UInt64(Int.max))
        let result = child.terminated.wait(timeout: .now() + .nanoseconds(Int(remaining)))
        if result == .timedOut {
            if child.process.isRunning { child.process.terminate() }
            let cleanup = max(0, min(cleanupAllowanceMilliseconds, 5000))
            let reaped = child.terminated.wait(timeout: .now() + .milliseconds(cleanup)) == .success
            if reaped { child.process.waitUntilExit() }
            let status: Any = reaped ? child.process.terminationStatus as Any : NSNull()
            return ["pid": child.pid, "wait_completed": reaped, "normal": false,
                    "termination_reason": "timeout", "status": status]
        }
        child.process.waitUntilExit()
        let normal = child.process.terminationReason == .exit
        return ["pid": child.pid, "wait_completed": true, "normal": normal,
                "termination_reason": normal ? "exit" : "signal", "status": child.process.terminationStatus]
    }

    func sessionAdmission(settingsComplete: Bool, exactWindowJoin: Bool,
                          lifetimeProven: Bool, pid: pid_t) throws -> SessionAdmission {
        let permissions = permissionPreflight()
        guard permissions["accessibility"] as? Bool == true,
              permissions["event_posting"] as? Bool == true,
              permissions["screen_capture"] as? Bool == true else { throw HarnessError.nativeGateClosed }
        guard exactWindowJoin else { throw HarnessError.undecidableWindowJoin }
        guard settingsComplete, lifetimeProven, pid > 0 else { throw HarnessError.nativeGateClosed }
        return SessionAdmission(decisionHash: decision.decisionHash, processPID: pid)
    }
}

private func admitNative(decisionPath: String, privateReceiptPath: String) throws -> Blocker {
    let adapters = try DiagnosticAdapters(decisionPath: decisionPath, privateReceiptPath: privateReceiptPath)
    let permissions = adapters.permissionPreflight()
    guard permissions["accessibility"] as? Bool == true,
          permissions["event_posting"] as? Bool == true,
          permissions["screen_capture"] as? Bool == true else { return .permissionUnavailable }
    // No offline evidence establishes a deterministic window join, complete
    // runtime settings, or direct GUI lifetime. No launch capability is issued.
    return .windowJoinUnavailable
}

private func run(arguments: [String]) -> Int32 {
    if arguments.count == 6, arguments[1] == "--offline-contract", arguments[2] == "--request",
       arguments[4] == "--receipt" {
        do {
            let requestData = try readNoFollow(arguments[3], limit: 2 * 1024 * 1024, privateFile: true)
            guard let requestValue = try JSONSerialization.jsonObject(with: requestData) as? Record else {
                throw HarnessError.invalidRequest
            }
            let adapterSpy = OfflineAdapterSpy()
            let envelope = try offlineEnvelope(requestValue, adapters: adapterSpy)
            guard adapterSpy.callCount == 0 else { throw HarnessError.invalidRequest }
            try writeExclusivePrivate(envelope, to: arguments[5])
            print("PASS offline-harness disposition=no-go native_calls=0 launches=0 key_events=0")
            return 0
        } catch {
            print("FAIL offline-harness code=private-receipt-unavailable")
            return 1
        }
    }
    if arguments.count == 6, arguments[1] == "--native-once", arguments[2] == "--decision",
       arguments[4] == "--private-receipt" {
        let decisionPath = arguments[3]
        let privateReceiptPath = arguments[5]
        do {
            let blocker = try admitNative(decisionPath: decisionPath, privateReceiptPath: privateReceiptPath)
            print("NO-GO blocker=\(blocker.rawValue) launches=0 key_events=0")
            return 0
        } catch HarnessError.nativeGateClosed {
            print("NO-GO blocker=source-unreviewed launches=0 key_events=0")
            return 0
        } catch {
            print("NO-GO blocker=permission-unavailable launches=0 key_events=0")
            return 0
        }
    }
    print("usage: --offline-contract --request PATH --receipt PATH | --native-once --decision PATH --private-receipt PATH")
    return 2
}

exit(run(arguments: CommandLine.arguments))
