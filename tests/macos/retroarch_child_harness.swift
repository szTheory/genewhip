// Offline reducer and receipt writer for the proposed owned-child route.
// The offline CLI below only constructs FakeProcess/FakeClock values. Native
// event, capture, permission, and process boundaries are interfaces, not calls.
import Foundation
import Darwin
import CoreFoundation
import Dispatch
import CryptoKit
import CoreGraphics
import ScreenCaptureKit
import AppKit
import ImageIO

typealias JSON = [String: Any]

final class NativeSessionCallSpy {
    private static let lock = NSLock(); private static var value = 0
    static func record() { lock.lock(); value += 1; lock.unlock() }
    static func snapshot() -> Int { lock.lock(); defer { lock.unlock() }; return value }
}

protocol ChildProcessBoundary {
    func terminal() -> ChildTerminal
}
protocol EventBoundary { func edges() -> [EventReceipt] }
protocol CaptureBoundary { func snapshots() -> [CaptureReceipt] }
protocol PermissionBoundary { func availableWithoutPrompt() -> Bool }
protocol MonotonicBoundary { func elapsedNanos() -> UInt64 }

struct ChildTerminal {
    let pid: Int32
    let startToken: UInt64
    let executablePath: String
    let terminationReason: String
    let terminationStatus: Int32?
    let timedOut: Bool
    let cleanupConfirmed: Bool
}
enum KeyEdge: String { case enterDown, enterUp, dDown, dUp }
struct EventReceipt { let edge: KeyEdge; let targetPID: Int32; let targetStartToken: UInt64; let timestampNanos: UInt64; let released: Bool }
struct CaptureReceipt { let ownerPID: Int32; let ownerStartToken: UInt64; let windowID: UInt32; let onScreen: Bool; let sameRetainedWindow: Bool; let fresh: Bool }

enum ExecutableAdmission: String, Equatable { case absent, present, ambiguous, incomplete }
enum AdmissionQueryReason: String, Error {
    case completeStableEmptySnapshot = "complete-stable-empty-snapshot"
    case exactExecutableVisible = "exact-executable-visible"
    case multipleExactExecutablesVisible = "multiple-exact-executables-visible"
    case processListUnavailable = "process-list-unavailable"
    case processListCapExceeded = "process-list-cap-exceeded"
    case processListInvalidLength = "process-list-invalid-length"
    case processListTruncatedOrGrown = "process-list-truncated-or-grown"
    case processMetadataUnavailable = "process-metadata-unavailable"
    case processIdentityInfoNotFound = "process-identity-info-not-found"
    case processIdentityInfoDenied = "process-identity-info-denied"
    case processIdentityInfoOther = "process-identity-info-other"
    case processIdentityInfoUnexpectedSize = "process-identity-info-unexpected-size"
    case processUIDInfoNotFound = "process-uid-info-not-found"
    case processUIDInfoDenied = "process-uid-info-denied"
    case processUIDInfoOther = "process-uid-info-other"
    case processUIDInfoUnexpectedSize = "process-uid-info-unexpected-size"
    case processStartInfoNotFound = "process-start-info-not-found"
    case processStartInfoDenied = "process-start-info-denied"
    case processStartInfoOther = "process-start-info-other"
    case processStartInfoUnexpectedSize = "process-start-info-unexpected-size"
    case processPathNotFound = "process-path-not-found"
    case processPathDenied = "process-path-denied"
    case processPathOther = "process-path-other"
    case processPathUnexpectedSize = "process-path-unexpected-size"
    case processStateUnknown = "process-state-unknown"
    case zombieIdentityUnconfirmed = "zombie-identity-unconfirmed"
    case processIdentityDrift = "process-identity-drift"
    case deadlineExpired = "deadline-expired"
    case snapshotDrift = "snapshot-drift"
    case snapshotIncomplete = "snapshot-incomplete"

    var isRetryableMetadataFailure: Bool {
        switch self {
        case .processMetadataUnavailable, .processIdentityDrift,
             .processIdentityInfoNotFound, .processIdentityInfoDenied, .processIdentityInfoOther, .processIdentityInfoUnexpectedSize,
             .processStartInfoNotFound, .processStartInfoDenied, .processStartInfoOther, .processStartInfoUnexpectedSize,
             .processPathNotFound, .processPathDenied, .processPathOther, .processPathUnexpectedSize,
             .processStateUnknown, .zombieIdentityUnconfirmed:
            return true
        default: return false
        }
    }
}
struct AdmissionQueryResult: Equatable { let status: ExecutableAdmission; let reason: AdmissionQueryReason }
struct ProcessStatusIdentity: Equatable { let pid: Int32; let uid: uid_t; let start: UInt64; let path: String }

/// Shared identity decision; only the source of observations differs offline.
func ownsRetainedIdentity(expected: ProcessStatusIdentity, observed: ProcessStatusIdentity?,
                          retainedPID: Int32, retainedPath: String?, running: Bool,
                          currentUID: uid_t) -> Bool {
    running && expected.uid == currentUID && retainedPID == expected.pid &&
        retainedPath == expected.path && observed == expected
}
struct ProcessStatusSnapshot: Equatable {
    let complete: Bool
    let candidates: [ProcessStatusIdentity]
    let failureReason: AdmissionQueryReason?
    init(complete: Bool, candidates: [ProcessStatusIdentity], failureReason: AdmissionQueryReason? = nil) {
        self.complete = complete; self.candidates = candidates; self.failureReason = failureReason
    }
}
protocol UIDProcessListBoundary {
    func requiredBytes() -> Int32
    func fill(_ buffer: UnsafeMutableBufferPointer<pid_t>) -> Int32
}
enum UIDProcessListResult: Equatable {
    case complete([pid_t])
    case incomplete(AdmissionQueryReason)
}

/// Read a complete UID-scoped PID list despite ordinary size changes between libproc calls.
/// A full buffer is ambiguous (exact fit or truncation), so grow within fixed byte/retry limits.
func boundedUIDProcessList(_ boundary: UIDProcessListBoundary, deadlineNanos: UInt64,
                           capacityLimit: Int = 4 * 1024 * 1024,
                           slackBytes: Int = 64 * 1024,
                           growthRetries: Int = 2) -> UIDProcessListResult {
    let pidBytes = MemoryLayout<pid_t>.size
    guard capacityLimit >= pidBytes, slackBytes >= pidBytes, growthRetries >= 0 else {
        return .incomplete(.processListInvalidLength)
    }
    guard DispatchTime.now().uptimeNanoseconds < deadlineNanos else { return .incomplete(.deadlineExpired) }
    let required = boundary.requiredBytes()
    guard required > 0 else { return .incomplete(.processListUnavailable) }
    guard Int(required) <= capacityLimit else { return .incomplete(.processListCapExceeded) }
    guard Int(required) % pidBytes == 0 else { return .incomplete(.processListInvalidLength) }
    var capacity = min(capacityLimit, max(pidBytes, Int(required) + min(slackBytes, capacityLimit - Int(required))))
    var growths = 0
    while true {
        guard DispatchTime.now().uptimeNanoseconds < deadlineNanos else { return .incomplete(.deadlineExpired) }
        var pids = [pid_t](repeating: 0, count: capacity / pidBytes)
        let filled = pids.withUnsafeMutableBufferPointer { boundary.fill($0) }
        guard filled > 0 else { return .incomplete(.processListUnavailable) }
        guard Int(filled) <= capacity else { return .incomplete(.processListTruncatedOrGrown) }
        guard Int(filled) % pidBytes == 0 else { return .incomplete(.processListInvalidLength) }
        if Int(filled) < capacity {
            return .complete(Array(pids.prefix(Int(filled) / pidBytes)))
        }
        guard capacity < capacityLimit else { return .incomplete(.processListCapExceeded) }
        guard growths < growthRetries else { return .incomplete(.processListTruncatedOrGrown) }
        guard DispatchTime.now().uptimeNanoseconds < deadlineNanos else { return .incomplete(.deadlineExpired) }
        let latestRequired = boundary.requiredBytes()
        guard latestRequired > 0 else { return .incomplete(.processListUnavailable) }
        guard Int(latestRequired) <= capacityLimit else { return .incomplete(.processListCapExceeded) }
        guard Int(latestRequired) % pidBytes == 0 else { return .incomplete(.processListInvalidLength) }
        let slack = min(slackBytes, capacityLimit - capacity)
        let expanded = min(capacityLimit, max(capacity + slack, Int(latestRequired) + min(slackBytes, capacityLimit - Int(latestRequired))))
        guard expanded > capacity else { return .incomplete(.processListCapExceeded) }
        capacity = expanded
        growths += 1
    }
}
protocol ProcessStatusBoundary { func snapshot(executablePath: String, currentUID: uid_t, deadlineNanos: UInt64) -> ProcessStatusSnapshot }
struct CurrentExecutableAdmission {
    static func evaluate(_ snapshot: ProcessStatusSnapshot) -> ExecutableAdmission {
        guard snapshot.complete else { return .incomplete }
        if snapshot.candidates.count > 1 { return .ambiguous }
        return snapshot.candidates.isEmpty ? .absent : .present
    }
    static func query(_ boundary: ProcessStatusBoundary, executablePath: String, currentUID: uid_t,
                      deadlineNanos: UInt64) -> ExecutableAdmission {
        return queryDetailed(boundary, executablePath: executablePath, currentUID: currentUID,
                             deadlineNanos: deadlineNanos).status
    }
    static func queryDetailed(_ boundary: ProcessStatusBoundary, executablePath: String, currentUID: uid_t,
                              deadlineNanos: UInt64) -> AdmissionQueryResult {
        func snapshotWithOneMetadataRetry() -> ProcessStatusSnapshot {
            let value = boundary.snapshot(executablePath: executablePath, currentUID: currentUID,
                                          deadlineNanos: deadlineNanos)
            guard !value.complete, value.failureReason?.isRetryableMetadataFailure == true,
                  DispatchTime.now().uptimeNanoseconds < deadlineNanos else { return value }
            return boundary.snapshot(executablePath: executablePath, currentUID: currentUID,
                                     deadlineNanos: deadlineNanos)
        }
        let first = snapshotWithOneMetadataRetry()
        guard first.complete else { return AdmissionQueryResult(status: .incomplete, reason: first.failureReason ?? .snapshotIncomplete) }
        guard DispatchTime.now().uptimeNanoseconds < deadlineNanos else {
            return AdmissionQueryResult(status: .incomplete, reason: .deadlineExpired)
        }
        let second = snapshotWithOneMetadataRetry()
        guard second.complete else { return AdmissionQueryResult(status: .incomplete, reason: second.failureReason ?? .snapshotIncomplete) }
        guard first == second else { return AdmissionQueryResult(status: .incomplete, reason: .snapshotDrift) }
        guard DispatchTime.now().uptimeNanoseconds < deadlineNanos else {
            return AdmissionQueryResult(status: .incomplete, reason: .deadlineExpired)
        }
        let status = evaluate(second)
        switch status {
        case .absent: return AdmissionQueryResult(status: status, reason: .completeStableEmptySnapshot)
        case .present: return AdmissionQueryResult(status: status, reason: .exactExecutableVisible)
        case .ambiguous: return AdmissionQueryResult(status: status, reason: .multipleExactExecutablesVisible)
        case .incomplete: return AdmissionQueryResult(status: status, reason: .snapshotIncomplete)
        }
    }
    static func confirmsSoleOwnedChild(_ boundary: ProcessStatusBoundary, expected: ProcessStatusIdentity,
                                       deadlineNanos: UInt64) -> Bool {
        let first = boundary.snapshot(executablePath: expected.path, currentUID: expected.uid, deadlineNanos: deadlineNanos)
        guard first.complete, DispatchTime.now().uptimeNanoseconds < deadlineNanos else { return false }
        let second = boundary.snapshot(executablePath: expected.path, currentUID: expected.uid, deadlineNanos: deadlineNanos)
        return second.complete && first == second && first.candidates == [expected] &&
            DispatchTime.now().uptimeNanoseconds < deadlineNanos
    }
}

struct ReviewedRouteAuthorization {
    fileprivate let fields: [String: String]
    private init(fields: [String: String]) { self.fields = fields }
    private static func bool(_ object: JSON, _ key: String, _ expected: Bool) -> Bool {
        guard let value = object[key] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return value.boolValue == expected
    }
    private static func integer(_ object: JSON, _ key: String, _ expected: Int) -> Bool {
        return strictJSONInteger(object[key]) == expected
    }
    static func validate(decision: JSON, expected: [String: String]) throws -> ReviewedRouteAuthorization {
        let selections = ["approve-reviewed-route", "preserve-stop"]
        guard Set(decision.keys) == Set(["selection", "direct_child_launch", "settings_proof_amendment",
                                         "max_sessions", "session_limit_ms", "no_retries", "permission_changes_allowed"] + Array(expected.keys)),
              let selection = decision["selection"] as? String, selections.contains(selection),
              selection == "approve-reviewed-route",
              bool(decision, "direct_child_launch", true),
              decision["settings_proof_amendment"] as? String == "controlled-config-observed-behavior",
              integer(decision, "max_sessions", 2),
              integer(decision, "session_limit_ms", 120000),
              bool(decision, "no_retries", true),
              bool(decision, "permission_changes_allowed", false) else { throw HarnessError.authorization }
        var bound: [String: String] = [:]
        for (key, digest) in expected {
            guard digest.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  decision[key] as? String == digest else { throw HarnessError.authorization }
            bound[key] = digest
        }
        return ReviewedRouteAuthorization(fields: bound)
    }
    static func validateSuccessor(decision: JSON, expected: [String: String]) throws -> ReviewedRouteAuthorization {
        var policy: JSON = [
            "schema": "genewhip-phase9-standing-recovery-authority.v1", "decision": "D-21",
            "max_sessions_per_batch": 2, "session_deadline_ms_inclusive": 120000, "max_key_hold_ms": 1000,
            "second_session_requires": ["all_first_session_checkpoints", "normal_exit_status_zero",
                "confirmed_direct_child_and_controller_reap", "fresh_absent_current_admission"],
            "later_batch_requires": ["classified_failure", "evidence_supported_offline_correction", "relevant_passing_tests",
                "independent_final_source_review", "fresh_source_bound_readiness", "positive_current_admission", "confirmed_owned_cleanup"],
            "cumulative_batch_limit": NSNull(), "identity": "successor_batch_source_review_readiness",
            "permission_changes_allowed": false, "new_control_channel_allowed": false,
            "unowned_termination_allowed": false, "force_kill_allowed": false,
            "historical_09_19": ["outcome": "no-go", "claim": "spent", "launch_terminal_cleanup": "unknown",
                "external_claim_bytes": "unverified_and_unaccessed", "absence_proves_historical_cleanup": false],
            "proof_strategy": "controlled-config-observed-behavior", "settings_effective": "unknown", "focus": "unknown"
        ]
        for (key, value) in expected { policy[key] = value }
        guard NSDictionary(dictionary: decision).isEqual(to: policy) else { throw HarnessError.authorization }
        var bound: [String: String] = [:]
        for (key, digest) in expected {
            guard digest.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  decision[key] as? String == digest else { throw HarnessError.authorization }
            bound[key] = digest
        }
        return ReviewedRouteAuthorization(fields: bound)
    }
    static func validatePrivateRoute(authority: JSON, decision: JSON,
                                     expected: [String: String]) throws -> ReviewedRouteAuthorization {
        let requiredHashes: Set<String> = ["app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
            "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256", "authority_sha256", "review_sha256",
            "readiness_sha256", "source_sha256", "portable_marker_sha256"]
        let successorPaths: [String: String] = [
            "readiness_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-READINESS.json",
            "review_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-REVIEW.md"
        ]
        let isSuccessor = Set(expected.keys) == requiredHashes.union(successorPaths.keys)
        let expectedKeys = isSuccessor ? requiredHashes.union(successorPaths.keys) : requiredHashes
        let policyRequired: Set<String> = ["schema", "decision", "admission", "installation", "portable_marker",
            "route_reservation", "max_sessions_per_batch", "session_deadline_ms_inclusive", "max_key_hold_ms",
            "permission_changes_allowed", "new_control_channel_allowed", "unowned_termination_allowed",
            "force_kill_allowed", "global_process_enumeration", "same_pid_window_required", "focus",
            "synthetic_acceptance_eligible", "historical_09_19", "settings_effective", "proof_strategy"]
        guard Set(expected.keys) == expectedKeys,
              (!isSuccessor || successorPaths.allSatisfy({ expected[$0.key] == $0.value })),
              Set(authority.keys) == policyRequired,
              authority["schema"] as? String == "genewhip-phase9-private-route-authority.v1",
              authority["decision"] as? String == "D-22", authority["admission"] as? String == "direct-owned-child",
              authority["installation"] as? String == "complete-unchanged-private-copy",
              authority["portable_marker"] as? String == "outside-app-bundle",
              authority["route_reservation"] as? String == "atomic-exclusive-owner-token",
              strictJSONInteger(authority["max_sessions_per_batch"]) == 2,
              strictJSONInteger(authority["session_deadline_ms_inclusive"]) == 120000,
              strictJSONInteger(authority["max_key_hold_ms"]) == 1000,
              bool(authority, "permission_changes_allowed", false),
              bool(authority, "new_control_channel_allowed", false),
              bool(authority, "unowned_termination_allowed", false),
              bool(authority, "force_kill_allowed", false),
              bool(authority, "global_process_enumeration", false),
              bool(authority, "same_pid_window_required", true),
              authority["focus"] as? String == "unknown",
              bool(authority, "synthetic_acceptance_eligible", false),
              authority["settings_effective"] as? String == "unknown",
              authority["proof_strategy"] as? String == "controlled-config-observed-behavior" else {
            throw HarnessError.authorization
        }
        var joined = authority
        for (key, value) in expected { joined[key] = value }
        guard NSDictionary(dictionary: decision).isEqual(to: joined) else { throw HarnessError.authorization }
        var bound: [String: String] = [:]
        for (key, value) in expected {
            if let canonicalPath = successorPaths[key] {
                guard isSuccessor, value == canonicalPath else { throw HarnessError.authorization }
            } else {
                guard requiredHashes.contains(key),
                      value.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                    throw HarnessError.authorization
                }
            }
            bound[key] = value
        }
        return ReviewedRouteAuthorization(fields: bound)
    }
}

func privateInstallManifestMatches(app: URL, manifestURL: URL, treeSHA256: String,
                                   manifestFileSHA256: String) -> Bool {
    guard fileSHA256(manifestURL) == manifestFileSHA256,
          let raw = try? readPrivate(manifestURL.path), uniqueFlatKeys(raw),
          let manifest = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          Set(manifest.keys) == Set(["schema", "entries", "entry_count", "total_bytes", "tree_sha256"]),
          manifest["schema"] as? String == "genewhip-retroarch-private-install-manifest.v1",
          manifest["tree_sha256"] as? String == treeSHA256,
          let entries = manifest["entries"] as? [JSON],
          strictJSONInteger(manifest["entry_count"]) == entries.count else { return false }
    var seen = Set<String>()
    let appPath = app.standardizedFileURL.path
    for entry in entries {
        guard let relative = entry["path"] as? String, !relative.isEmpty,
              !relative.hasPrefix("/"), !relative.split(separator: "/").contains(".."),
              seen.insert(relative).inserted,
              let kind = entry["kind"] as? String,
              let mode = strictJSONInteger(entry["mode"]),
              let flags = strictJSONInteger(entry["flags"]),
              let expectedXattrs = entry["xattrs"] as? [[Any]] else { return false }
        let path = relative == "." ? app : app.appendingPathComponent(relative).standardizedFileURL
        guard path.path == appPath || path.path.hasPrefix(appPath + "/") else { return false }
        var info = stat()
        guard lstat(path.path, &info) == 0, Int(info.st_mode & 0o7777) == mode,
              Int(info.st_flags) == flags else { return false }
        let actualKind = (info.st_mode & S_IFMT) == S_IFDIR ? "directory" :
            (info.st_mode & S_IFMT) == S_IFLNK ? "symlink" :
            (info.st_mode & S_IFMT) == S_IFREG ? "file" : "special"
        guard actualKind == kind else { return false }
        if kind == "file" {
            guard info.st_nlink == 1, fileSHA256(path) == entry["sha256"] as? String,
                  strictJSONInteger(entry["size"]) == Int(info.st_size) else { return false }
        } else if kind == "symlink" {
            guard let target = entry["target"] as? String, !target.hasPrefix("/"),
                  (path.deletingLastPathComponent().appendingPathComponent(target).standardizedFileURL.path == appPath ||
                   path.deletingLastPathComponent().appendingPathComponent(target).standardizedFileURL.path.hasPrefix(appPath + "/")),
                  (try? FileManager.default.destinationOfSymbolicLink(atPath: path.path)) == target else { return false }
        }
        let attrs = listxattr(path.path, nil, 0, XATTR_NOFOLLOW)
        guard attrs >= 0 else { return false }
        var attrBytes = [CChar](repeating: 0, count: max(1, attrs))
        let attrCount = listxattr(path.path, &attrBytes, attrs, XATTR_NOFOLLOW)
        guard attrCount == attrs else { return false }
        let names = attrs == 0 ? [] : String(decoding: attrBytes.prefix(attrCount).map { UInt8(bitPattern: $0) },
                                               as: UTF8.self).split(separator: "\0").map(String.init).sorted()
        guard names.count == expectedXattrs.count else { return false }
        for (index, name) in names.enumerated() {
            let expected = expectedXattrs[index]
            guard expected.count == 2, expected[0] as? String == name,
                  let expectedHash = expected[1] as? String else { return false }
            let size = getxattr(path.path, name, nil, 0, 0, XATTR_NOFOLLOW)
            guard size >= 0 else { return false }
            var data = [UInt8](repeating: 0, count: size)
            let count = getxattr(path.path, name, &data, size, 0, XATTR_NOFOLLOW)
            guard count == size,
                  SHA256.hash(data: Data(data)).map({ String(format: "%02x", $0) }).joined() == expectedHash else { return false }
        }
    }
    guard let enumerator = FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil, options: []) else { return false }
    var actual: Set<String> = ["."]
    for case let path as URL in enumerator {
        let relative = String(path.standardizedFileURL.path.dropFirst(appPath.count + 1))
        actual.insert(relative)
    }
    return actual == seen
}

func privatePortableMarkerMatches(_ url: URL, expectedSHA256: String) -> Bool {
    guard expectedSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          fileSHA256(url) == expectedSHA256 else { return false }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return false }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1,
          info.st_uid == getuid(), (info.st_mode & 0o777) == 0o600, info.st_size == 1 else { return false }
    var marker = [UInt8](repeating: 0, count: 1)
    return read(fd, &marker, 1) == 1 && marker == [0x0a]
}

struct ChildLaunchSpec {
    let executable: URL
    let config: URL
    let module: URL
    let fixture: URL
    static func privateOwnedPathsAreValid(projectRoot: URL, privateRoot: URL,
                                          executable: URL, config: URL,
                                          module: URL, fixture: URL) -> Bool {
        let projectRoot = projectRoot.standardizedFileURL
        let privateRoot = privateRoot.standardizedFileURL
        let privateBase = projectRoot.appendingPathComponent("build/phase9-private-retroarch", isDirectory: true)
        let expectedExecutable = privateBase.appendingPathComponent(
            "install/RetroArch.app/Contents/MacOS/RetroArch").standardizedFileURL
        let batchPrefix = privateBase.appendingPathComponent("batches", isDirectory: true).path + "/"
        return executable.standardizedFileURL == expectedExecutable &&
            privateRoot.path.hasPrefix(batchPrefix) && privateRoot.path != batchPrefix &&
            config.standardizedFileURL.path == privateRoot.appendingPathComponent("retroarch.cfg").path &&
            module.standardizedFileURL == projectRoot.appendingPathComponent(
                "build/phase9-regression/genewhip_libretro.dylib").standardizedFileURL &&
            fixture.standardizedFileURL == projectRoot.appendingPathComponent(
                "fixtures/independent-game-v2/game.bin").standardizedFileURL
    }

    func arguments(projectRoot: URL, privateRoot: URL, expectedConfigSHA256: String,
                   expectedInstallManifestSHA256: String = "", expectedInstallManifestFileSHA256: String = "",
                   policy: SessionAdmissionPolicy = .legacyGlobalAdmission) throws -> [String] {
        let expectedModule = projectRoot.appendingPathComponent("build/phase9-regression/genewhip_libretro.dylib").standardizedFileURL
        let expectedFixture = projectRoot.appendingPathComponent("fixtures/independent-game-v2/game.bin").standardizedFileURL
        let tempRoot = URL(fileURLWithPath: NSTemporaryDirectory()).standardizedFileURL.path
        let executableAllowed: Bool
        let privateRootAllowed: Bool
        switch policy {
        case .legacyGlobalAdmission:
            executableAllowed = executable.path == "/Applications/RetroArch.app/Contents/MacOS/RetroArch"
            privateRootAllowed = privateRoot.standardizedFileURL.path.hasPrefix(
                tempRoot.hasSuffix("/") ? tempRoot : tempRoot + "/")
        case .privateOwnedChild:
            executableAllowed = Self.privateOwnedPathsAreValid(projectRoot: projectRoot, privateRoot: privateRoot,
                executable: executable, config: config, module: module, fixture: fixture)
            privateRootAllowed = executableAllowed
        }
        guard executableAllowed,
              module.standardizedFileURL == expectedModule,
              fixture.standardizedFileURL == expectedFixture,
              config.standardizedFileURL.path == privateRoot.appendingPathComponent("retroarch.cfg").standardizedFileURL.path,
              privateRootAllowed else {
            throw HarnessError.arguments
        }
        if case .privateOwnedChild = policy {
            let privateBase = projectRoot.appendingPathComponent("build/phase9-private-retroarch", isDirectory: true)
            let app = privateBase.appendingPathComponent("install/RetroArch.app", isDirectory: true)
            let manifest = privateBase.appendingPathComponent("install-manifest.json")
            guard privateInstallManifestMatches(app: app, manifestURL: manifest,
                    treeSHA256: expectedInstallManifestSHA256,
                    manifestFileSHA256: expectedInstallManifestFileSHA256) else { throw HarnessError.arguments }
        }
        let fd = open(config.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw HarnessError.arguments }
        var info = stat(); let safe = fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG &&
            info.st_uid == getuid() && (info.st_mode & 0o777) == 0o600 && info.st_size <= 2 * 1024 * 1024
        _ = close(fd)
        let dirFD = open(privateRoot.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        var dirInfo = stat()
        let privateDirectorySafe = dirFD >= 0 && fstat(dirFD, &dirInfo) == 0 && (dirInfo.st_mode & S_IFMT) == S_IFDIR &&
            dirInfo.st_uid == getuid() && (dirInfo.st_mode & 0o777) == 0o700
        if dirFD >= 0 { _ = close(dirFD) }
        guard safe, privateDirectorySafe,
              expectedConfigSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              fileSHA256(config) == expectedConfigSHA256,
              fileSHA256(executable) == "ed90b54434a2899de0ddbfed59f335255fb462c8691bd970a1a761ebb5656d65",
              fileSHA256(module) == "5cb9ed77f0e4a6847027ae840963d547842b7dd9509d98d7485444827869213d",
              fileSHA256(fixture) == "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb" else { throw HarnessError.arguments }
        return ["--config", config.path, "--libretro", module.path, fixture.path]
    }
}

func fileSHA256(_ url: URL) -> String? {
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return nil }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1,
          info.st_size >= 0, info.st_size <= 2 * 1024 * 1024 * 1024 else { return nil }
    var hash = SHA256(); var chunk = [UInt8](repeating: 0, count: 1024 * 1024)
    while true {
        let n = read(fd, &chunk, chunk.count)
        if n == 0 { break }
        guard n > 0 else { return nil }
        hash.update(data: Data(chunk.prefix(n)))
    }
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
}

final class OwnedChild {
    let process: Process
    let pid: Int32
    let startToken: UInt64
    let executablePath: String
    let uid: uid_t
    let launchedAtNanos: UInt64
    let sessionDeadlineNanos: UInt64
    var workDeadlineNanos: UInt64 {
        let cleanupReserve: UInt64 = 10_000_000_000
        return sessionDeadlineNanos > cleanupReserve ? sessionDeadlineNanos - cleanupReserve : launchedAtNanos
    }
    let terminationSignal: DispatchSemaphore
    let bindingValidator: () -> Bool
    private let keyLock = NSLock()
    private var heldKeys: [CGKeyCode: UInt64] = [:]
    func noteKeyDown(_ key: CGKeyCode, at timestamp: UInt64) {
        keyLock.lock(); defer { keyLock.unlock() }; heldKeys[key] = timestamp
    }
    func keyReleaseDeadline(_ key: CGKeyCode) -> UInt64? {
        keyLock.lock(); defer { keyLock.unlock() }
        guard let start = heldKeys[key] else { return nil }
        let (end, overflow) = start.addingReportingOverflow(1_000_000_000)
        return overflow ? nil : min(end, sessionDeadlineNanos)
    }
    func noteKeyReleased(_ key: CGKeyCode) {
        keyLock.lock(); defer { keyLock.unlock() }; heldKeys.removeValue(forKey: key)
    }
    init(process: Process, pid: Int32, startToken: UInt64, executablePath: String, uid: uid_t,
         launchedAtNanos: UInt64, sessionDeadlineNanos: UInt64, terminationSignal: DispatchSemaphore,
         bindingValidator: @escaping () -> Bool = { true }) {
        self.process = process; self.pid = pid; self.startToken = startToken
        self.executablePath = executablePath; self.uid = uid; self.launchedAtNanos = launchedAtNanos
        self.sessionDeadlineNanos = sessionDeadlineNanos
        self.terminationSignal = terminationSignal
        self.bindingValidator = bindingValidator
    }
    func stillOwnsProcess(validateBindings: Bool = true) -> Bool {
        NativeSessionCallSpy.record()
        guard process.isRunning, let start = processStartIdentity(pid),
              let path = processExecutablePath(pid), let observedUID = processUserIdentity(pid) else { return false }
        let expected = ProcessStatusIdentity(pid: pid, uid: uid, start: startToken, path: executablePath)
        let observed = ProcessStatusIdentity(pid: process.processIdentifier, uid: observedUID, start: start, path: path)
        return ownsRetainedIdentity(expected: expected, observed: observed,
            retainedPID: process.processIdentifier, retainedPath: process.executableURL?.path,
            running: process.isRunning, currentUID: getuid()) && (!validateBindings || bindingValidator())
    }
}

struct FoundationChildProcess {
    func launch(spec: ChildLaunchSpec, authorization: ReviewedRouteAuthorization,
                root: URL, sequence: Int, claimNumber: Int,
                policy: SessionAdmissionPolicy = .legacyGlobalAdmission) throws -> OwnedChild {
        let launchedAtNanos = DispatchTime.now().uptimeNanoseconds
        let (sessionDeadlineNanos, overflow) = launchedAtNanos.addingReportingOverflow(120_000_000_000)
        guard !overflow else { throw HarnessError.processIdentity }
        guard authorization.fields["app_sha256"] == "ed90b54434a2899de0ddbfed59f335255fb462c8691bd970a1a761ebb5656d65",
              authorization.fields["module_sha256"] == "5cb9ed77f0e4a6847027ae840963d547842b7dd9509d98d7485444827869213d",
              authorization.fields["fixture_sha256"] == "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb" else {
            throw HarnessError.authorization
        }
        let privateRoot = spec.config.deletingLastPathComponent()
        let projectRoot = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        let privateInstallRoot = projectRoot.appendingPathComponent("build/phase9-private-retroarch", isDirectory: true)
        let manifestURL = privateInstallRoot.appendingPathComponent("install-manifest.json")
        let portableMarkerURL = privateInstallRoot.appendingPathComponent("install/portable.txt")
        if case .privateOwnedChild = policy {
            guard privatePortableMarkerMatches(portableMarkerURL,
                expectedSHA256: authorization.fields["portable_marker_sha256"] ?? "") else {
                throw HarnessError.arguments
            }
        }
        let args = try spec.arguments(projectRoot: projectRoot, privateRoot: privateRoot,
            expectedConfigSHA256: authorization.fields["config_sha256"] ?? "",
            expectedInstallManifestSHA256: authorization.fields["install_manifest_sha256"] ?? "",
            expectedInstallManifestFileSHA256: authorization.fields["install_manifest_file_sha256"] ?? "",
            policy: policy)
        let process = Process()
        process.executableURL = spec.executable
        process.arguments = args
        if case .privateOwnedChild = policy {
            let privateHome = privateRoot.appendingPathComponent("home", isDirectory: true)
            var homeInfo = stat()
            guard lstat(privateHome.path, &homeInfo) == 0,
                  (homeInfo.st_mode & S_IFMT) == S_IFDIR,
                  homeInfo.st_uid == getuid(), (homeInfo.st_mode & 0o777) == 0o700 else {
                throw HarnessError.arguments
            }
            var environment = ProcessInfo.processInfo.environment
            environment["HOME"] = privateHome.path
            process.environment = environment
        }
        let signal = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in signal.signal() }
        var launchAttempt: JSON = ["schema": "child-launch-attempt.v1", "sequence": sequence,
                                  "claim_number": claimNumber, "executable": spec.executable.path,
                                  "arguments": args, "app_sha256": authorization.fields["app_sha256"] ?? "",
                                  "module_sha256": authorization.fields["module_sha256"] ?? "",
                                  "config_sha256": authorization.fields["config_sha256"] ?? "",
                                  "fixture_sha256": authorization.fields["fixture_sha256"] ?? "",
                                  "deadline_ns": sessionDeadlineNanos]
        if case .privateOwnedChild = policy {
            launchAttempt["schema"] = "private-route-launch-attempt.v1"
            launchAttempt["policy"] = "D-22"
            for key in ["install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                        "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
                        "portable_marker_sha256"] {
                launchAttempt[key] = authorization.fields[key] ?? ""
            }
        }
        try persistLaunchAttemptAndInvoke(launchAttempt,
            root.appendingPathComponent("session-\(sequence)-launch-attempt.json").path, beforeLaunch: {
                if case .legacyGlobalAdmission = policy {
                    guard NativeChildAdapters.existingPinnedAppInstances(spec.executable) == .absent else {
                        throw HarnessError.processIdentity
                    }
                }
                guard DispatchTime.now().uptimeNanoseconds < sessionDeadlineNanos - 2_000_000_000 else {
                    throw HarnessError.deadline
                }
            }) {
                NativeSessionCallSpy.record()
                try process.run()
            }
        let pid = process.processIdentifier
        let observedStart = processStartIdentity(pid)
        let observedExecutable = processExecutablePath(pid)
        let observedUID = processUserIdentity(pid)
        guard let start = observedStart, observedUID == getuid(), observedExecutable == spec.executable.path,
              process.executableURL?.path == spec.executable.path else {
            if process.isRunning && process.processIdentifier == pid &&
                observedStart != nil && processStartIdentity(pid) == observedStart &&
                observedUID == getuid() && processUserIdentity(pid) == observedUID &&
                observedExecutable == spec.executable.path && processExecutablePath(pid) == observedExecutable &&
                DispatchTime.now().uptimeNanoseconds < sessionDeadlineNanos {
                process.terminate()
            }
            let cleanupConfirmed = signal.wait(timeout: DispatchTime(uptimeNanoseconds: sessionDeadlineNanos)) == .success && !process.isRunning
            let primary = ReceiptWriteFailure(operation: .ownershipObservation, code: "identity_unconfirmed",
                errnoValue: nil, output: .unknown,
                secondary: cleanupConfirmed ? [] : [["operation": ReceiptOperation.cleanupObservation.rawValue,
                    "error_code": "unknown", "errno": NSNull()]])
            throw StageReceiptFailure(completed: "launch_invoked", failed: "ownership_persist",
                claim: "consumed", launch: "started", ownership: "unknown",
                terminal: cleanupConfirmed ? "terminated" : "unknown",
                cleanup: cleanupConfirmed ? "confirmed" : "unknown", primary: primary)
        }
        var ownership: JSON = ["schema": "child-owned-process.v1", "sequence": sequence,
                               "claim_number": claimNumber, "pid": pid, "uid": getuid(), "start_token": start,
                               "executable": spec.executable.path, "app_sha256": authorization.fields["app_sha256"] ?? "",
                               "module_sha256": authorization.fields["module_sha256"] ?? "",
                               "config_sha256": authorization.fields["config_sha256"] ?? "",
                               "fixture_sha256": authorization.fields["fixture_sha256"] ?? "",
                               "arguments": args, "launched_at_ns": launchedAtNanos,
                               "deadline_ns": sessionDeadlineNanos]
        if case .privateOwnedChild = policy {
            ownership["schema"] = "private-route-owned-process.v1"
            ownership["policy"] = "D-22"
            for key in ["install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                        "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
                        "portable_marker_sha256"] {
                ownership[key] = authorization.fields[key] ?? ""
            }
        }
        do {
            try writeExclusive(ownership, root.appendingPathComponent("session-\(sequence)-owned-process.json").path)
        } catch let failure as ReceiptWriteFailure {
            if process.isRunning && process.processIdentifier == pid && processStartIdentity(pid) == start &&
                processUserIdentity(pid) == getuid() && processExecutablePath(pid) == spec.executable.path &&
                DispatchTime.now().uptimeNanoseconds < sessionDeadlineNanos { process.terminate() }
            let cleanupConfirmed = signal.wait(timeout: DispatchTime(uptimeNanoseconds: sessionDeadlineNanos)) == .success && !process.isRunning
            let ownershipFailure = ReceiptWriteFailure(operation: failure.operation, code: failure.code,
                errnoValue: failure.errnoValue, output: failure.output,
                secondary: failure.secondary + [["operation": ReceiptOperation.cleanupObservation.rawValue,
                    "error_code": "unknown", "errno": NSNull()]])
            throw StageReceiptFailure(completed: "launch_invoked", failed: "ownership_persist",
                                      claim: "consumed", launch: "started", ownership: "unknown",
                                      terminal: cleanupConfirmed ? "terminated" : "unknown",
                                      cleanup: cleanupConfirmed ? "confirmed" : "unknown", primary: ownershipFailure)
        } catch {
            throw HarnessError.processIdentity
        }
        return OwnedChild(process: process, pid: pid, startToken: start, executablePath: spec.executable.path,
                          uid: getuid(), launchedAtNanos: launchedAtNanos,
                          sessionDeadlineNanos: sessionDeadlineNanos,
                          terminationSignal: signal,
                          bindingValidator: {
                              if case .privateOwnedChild = policy {
                                  let appBundle = spec.executable.deletingLastPathComponent()
                                      .deletingLastPathComponent().deletingLastPathComponent()
                                  return fileSHA256(spec.config) == authorization.fields["config_sha256"] &&
                                      privateInstallManifestMatches(app: appBundle, manifestURL: manifestURL,
                                          treeSHA256: authorization.fields["install_manifest_sha256"] ?? "",
                                          manifestFileSHA256: authorization.fields["install_manifest_file_sha256"] ?? "") &&
                                      privatePortableMarkerMatches(portableMarkerURL,
                                          expectedSHA256: authorization.fields["portable_marker_sha256"] ?? "") &&
                                      fileSHA256(spec.executable) == authorization.fields["app_sha256"]
                              }
                              return true
                          })
    }

    func finish(_ child: OwnedChild, allowTermination: Bool = true) -> ChildTerminal {
        if !allowTermination {
            let observed = child.terminationSignal.wait(timeout: DispatchTime(uptimeNanoseconds: child.sessionDeadlineNanos)) == .success
            guard observed, !child.process.isRunning else {
                return ChildTerminal(pid: child.pid, startToken: child.startToken, executablePath: child.executablePath,
                    terminationReason: "unknown", terminationStatus: nil, timedOut: true, cleanupConfirmed: false)
            }
            return ChildTerminal(pid: child.pid, startToken: child.startToken, executablePath: child.executablePath,
                terminationReason: child.process.terminationReason == .exit ? "exit" : "uncaughtSignal",
                terminationStatus: child.process.terminationStatus, timedOut: false, cleanupConfirmed: true)
        }
        let cleanupWindow: UInt64 = 2_000_000_000
        let cleanupStart = child.sessionDeadlineNanos >= cleanupWindow ? child.sessionDeadlineNanos - cleanupWindow : child.launchedAtNanos
        let normalWaitUntil = min(cleanupStart, child.sessionDeadlineNanos)
        let exitedBeforeCleanup = child.terminationSignal.wait(timeout: DispatchTime(uptimeNanoseconds: normalWaitUntil)) == .success
        if !exitedBeforeCleanup {
            if child.stillOwnsProcess(), DispatchTime.now().uptimeNanoseconds < child.sessionDeadlineNanos {
                child.process.terminate()
            }
            let terminatedWithinDeadline = child.terminationSignal.wait(timeout: DispatchTime(uptimeNanoseconds: child.sessionDeadlineNanos)) == .success
            let cleanupConfirmed = terminatedWithinDeadline && !child.process.isRunning
            let reason = cleanupConfirmed && child.process.terminationReason == .uncaughtSignal ? "uncaughtSignal" : "timeout"
            return ChildTerminal(pid: child.pid, startToken: child.startToken, executablePath: child.executablePath,
                                 terminationReason: reason, terminationStatus: cleanupConfirmed ? child.process.terminationStatus : nil,
                                 timedOut: true, cleanupConfirmed: cleanupConfirmed)
        }
        let reason = child.process.terminationReason == .exit ? "exit" : "uncaughtSignal"
        return ChildTerminal(pid: child.pid, startToken: child.startToken, executablePath: child.executablePath,
                             terminationReason: reason, terminationStatus: child.process.terminationStatus,
                             timedOut: false, cleanupConfirmed: !child.process.isRunning)
    }
}

func processStartIdentity(_ pid: Int32) -> UInt64? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return info.pbi_start_tvsec &* 1_000_000 &+ info.pbi_start_tvusec
}

func processUserIdentity(_ pid: Int32) -> uid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return info.pbi_uid
}

func processExecutablePath(_ pid: Int32) -> String? {
    var buffer = [CChar](repeating: 0, count: 4096)
    let result = buffer.withUnsafeMutableBufferPointer { pointer in
        proc_pidpath(pid, pointer.baseAddress, UInt32(pointer.count))
    }
    guard result > 0 else { return nil }
    guard result < buffer.count else { return nil }
    return String(cString: buffer)
}

enum AdmissionMetadataStage { case identityInfo, uidInfo, startInfo, executablePath }

func finiteMetadataFailure(stage: AdmissionMetadataStage, errnoValue: Int32,
                           unexpectedSize: Bool = false) -> AdmissionQueryReason {
    let accessReason: (AdmissionQueryReason, AdmissionQueryReason, AdmissionQueryReason, AdmissionQueryReason)
    switch stage {
    case .identityInfo: accessReason = (.processIdentityInfoNotFound, .processIdentityInfoDenied,
                                        .processIdentityInfoOther, .processIdentityInfoUnexpectedSize)
    case .uidInfo: accessReason = (.processUIDInfoNotFound, .processUIDInfoDenied, .processUIDInfoOther, .processUIDInfoUnexpectedSize)
    case .startInfo: accessReason = (.processStartInfoNotFound, .processStartInfoDenied, .processStartInfoOther, .processStartInfoUnexpectedSize)
    case .executablePath: accessReason = (.processPathNotFound, .processPathDenied, .processPathOther, .processPathUnexpectedSize)
    }
    if unexpectedSize { return accessReason.3 }
    if errnoValue == ENOENT { return accessReason.0 }
    if errnoValue == EPERM || errnoValue == EACCES { return accessReason.1 }
    return accessReason.2
}

func admissionProcessBSDInfo(_ pid: Int32, stage: AdmissionMetadataStage) -> Result<proc_bsdinfo, AdmissionQueryReason> {
    var info = proc_bsdinfo()
    let expectedSize = Int32(MemoryLayout<proc_bsdinfo>.size)
    errno = 0
    let returnedSize = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, expectedSize)
    guard returnedSize == expectedSize else {
        return .failure(finiteMetadataFailure(stage: stage, errnoValue: returnedSize > 0 ? 0 : errno,
                                              unexpectedSize: returnedSize > 0))
    }
    return .success(info)
}

func admissionExecutablePath(_ pid: Int32) -> Result<String, AdmissionQueryReason> {
    var buffer = [CChar](repeating: 0, count: 4096)
    errno = 0
    let result = buffer.withUnsafeMutableBufferPointer { pointer in
        proc_pidpath(pid, pointer.baseAddress, UInt32(pointer.count))
    }
    guard result > 0 else {
        return .failure(finiteMetadataFailure(stage: .executablePath, errnoValue: errno))
    }
    guard result < buffer.count else {
        return .failure(finiteMetadataFailure(stage: .executablePath, errnoValue: 0, unexpectedSize: true))
    }
    return .success(String(cString: buffer))
}

struct AdmissionProcessMetadata: Equatable {
    let pid: Int32
    let uid: uid_t
    let start: UInt64
    let status: UInt32
    init(pid: Int32, uid: uid_t, start: UInt64, status: UInt32) {
        self.pid = pid; self.uid = uid; self.start = start; self.status = status
    }
    init(_ info: proc_bsdinfo) {
        pid = Int32(info.pbi_pid)
        uid = info.pbi_uid
        start = info.pbi_start_tvsec &* 1_000_000 &+ info.pbi_start_tvusec
        status = info.pbi_status
    }
}

enum AdmissionProcessClassification: Equatable {
    case candidate(ProcessStatusIdentity)
    case otherExecutable
    case confirmedZombie
    case incomplete(AdmissionQueryReason)
}

func classifyAdmissionProcess(pid: Int32, first: AdmissionProcessMetadata,
                              second: AdmissionProcessMetadata?,
                              executablePath: Result<String, AdmissionQueryReason>?,
                              currentUID: uid_t, targetPath: String) -> AdmissionProcessClassification {
    guard pid > 0, first.pid == pid, first.uid == currentUID else {
        return .incomplete(.processIdentityDrift)
    }
    let zombie = UInt32(SZOMB)
    if first.status == zombie {
        guard let second, second == first else { return .incomplete(.zombieIdentityUnconfirmed) }
        return .confirmedZombie
    }
    let recognized = [UInt32(SIDL), UInt32(SRUN), UInt32(SSLEEP), UInt32(SSTOP)]
    guard recognized.contains(first.status) else { return .incomplete(.processStateUnknown) }
    guard let second, second.pid == pid, second.uid == first.uid, second.start == first.start else {
        return .incomplete(.processIdentityDrift)
    }
    guard recognized.contains(second.status) else {
        return .incomplete(second.status == zombie ? .processIdentityDrift : .processStateUnknown)
    }
    guard let executablePath else { return .incomplete(.processStateUnknown) }
    switch executablePath {
    case .failure(let reason): return .incomplete(reason)
    case .success(let path):
        guard path == targetPath else { return .otherExecutable }
        return .candidate(ProcessStatusIdentity(pid: pid, uid: currentUID, start: first.start, path: path))
    }
}

struct FakeProcess: ChildProcessBoundary { let value: ChildTerminal; func terminal() -> ChildTerminal { value } }
struct FakeEvents: EventBoundary { let value: [EventReceipt]; func edges() -> [EventReceipt] { value } }
struct FakeCapture: CaptureBoundary { let value: [CaptureReceipt]; func snapshots() -> [CaptureReceipt] { value } }
struct FakePermission: PermissionBoundary { let value: Bool; func availableWithoutPrompt() -> Bool { value } }
struct FakeClock: MonotonicBoundary { let value: UInt64; func elapsedNanos() -> UInt64 { value } }

enum HarnessError: Error { case authorization, unsafeRequest, receipt, arguments, processIdentity, cleanupUnconfirmed, deadline }
func strictJSONInteger(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
    let encoding = String(cString: number.objCType)
    guard encoding != "f" && encoding != "d" else { return nil }
    return Int(number.stringValue)
}

enum ReceiptOperation: String {
    case openExclusive = "open_exclusive", write = "write", fileSync = "file_sync"
    case fileClose = "file_close", directorySync = "directory_sync", directoryClose = "directory_close"
    case processLaunch = "process_launch", cleanupObservation = "cleanup_observation"
    case claimObservation = "claim_observation"
    case ownershipObservation = "ownership_observation"
    case launchPreparation = "launch_preparation"
}
enum ReceiptOutputState: String { case absent, incomplete, durable, unknown }
struct ReceiptWriteFailure: Error {
    let operation: ReceiptOperation
    let code: String
    let errnoValue: Int32?
    let output: ReceiptOutputState
    let secondary: [JSON]
    init(operation: ReceiptOperation, code: String, errnoValue: Int32?, output: ReceiptOutputState,
         secondary: [JSON] = []) {
        self.operation = operation; self.code = code; self.errnoValue = errnoValue
        self.output = output; self.secondary = Array(secondary.prefix(8))
    }
}
struct StageReceiptFailure: Error {
    let completed: String
    let failed: String
    let claim: String
    let launch: String
    let ownership: String
    let terminal: String
    let cleanup: String
    let primary: ReceiptWriteFailure
}
func stageFailureRecord(sequence: Int, failure: StageReceiptFailure,
                        provenance: String = "offline-synthetic", synthetic: Bool = true) -> JSON {
    stageFailureRecord(sequence: sequence, failure: failure.primary, completed: failure.completed,
                       failed: failure.failed, claim: failure.claim, launch: failure.launch,
                       ownership: failure.ownership, terminal: failure.terminal, cleanup: failure.cleanup,
                       provenance: provenance, synthetic: synthetic)
}
func persistLaunchAttemptAndInvoke(_ attempt: JSON, _ path: String,
                                   beforeLaunch: () throws -> Void = {},
                                   inject: ((ReceiptOperation) throws -> Void)? = nil,
                                   launch: () throws -> Void) throws {
    do { try writeExclusive(attempt, path, inject: inject) }
    catch let failure as ReceiptWriteFailure {
        throw StageReceiptFailure(completed: "claim_consumed", failed: "launch_attempt_persist",
            claim: "consumed", launch: "not_invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "not_needed", primary: failure)
    } catch {
        let failure = ReceiptWriteFailure(operation: .write, code: "invalid_operation", errnoValue: nil, output: .absent)
        throw StageReceiptFailure(completed: "claim_consumed", failed: "launch_attempt_persist",
            claim: "consumed", launch: "not_invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "not_needed", primary: failure)
    }
    do { try beforeLaunch() }
    catch {
        let failure = ReceiptWriteFailure(operation: .launchPreparation, code: "launch_preparation_failed",
            errnoValue: nil, output: .absent)
        throw StageReceiptFailure(completed: "launch_attempt_persist", failed: "launch_invoked",
            claim: "consumed", launch: "not_invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "not_needed", primary: failure)
    }
    do { try launch() }
    catch {
        let failure = ReceiptWriteFailure(operation: .processLaunch, code: "process_failed", errnoValue: nil,
                                           output: .unknown)
        throw StageReceiptFailure(completed: "launch_attempt_persist", failed: "launch_invoked",
            claim: "consumed", launch: "invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "unknown", primary: failure)
    }
}
func runAfterClaim<Value>(sequence: Int, claimNumber: Int, prepareAndLaunch: () throws -> Value) throws -> Value {
    guard claimNumber == sequence else {
        let primary = ReceiptWriteFailure(operation: .claimObservation, code: "claim_mismatch",
                                          errnoValue: nil, output: .absent)
        throw StageReceiptFailure(completed: "claim_consumed", failed: "launch_preparation",
            claim: "consumed", launch: "not_invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "not_needed", primary: primary)
    }
    do { return try prepareAndLaunch() }
    catch let failure as StageReceiptFailure { throw failure }
    catch {
        let primary = ReceiptWriteFailure(operation: .launchPreparation, code: "launch_preparation_failed",
                                          errnoValue: nil, output: .absent)
        throw StageReceiptFailure(completed: "claim_consumed", failed: "launch_preparation",
            claim: "consumed", launch: "not_invoked", ownership: "unknown",
            terminal: "unknown", cleanup: "not_needed", primary: primary)
    }
}

/// Shared production boundary for a successor claim and the action it authorizes.
/// Offline tests inject the action; they never enter NativeChildAdapters.
func runSuccessorClaim<Value>(sequence: Int, batchID: String, claimURL: URL,
                              action: (Int) throws -> Value) throws -> Value {
    let claimNumber = try NativeChildAdapters.consumeSuccessorClaim(claimURL, sequence: sequence, batchID: batchID)
    return try runAfterClaim(sequence: sequence, claimNumber: claimNumber) {
        try action(claimNumber)
    }
}
func runSuccessorClaimAsync<Value>(sequence: Int, batchID: String, claimURL: URL,
                                   action: (Int) async throws -> Value) async throws -> Value {
    let claimNumber = try NativeChildAdapters.consumeSuccessorClaim(claimURL, sequence: sequence, batchID: batchID)
    guard claimNumber == sequence else {
        let primary = ReceiptWriteFailure(operation: .claimObservation, code: "claim_mismatch", errnoValue: nil, output: .incomplete)
        throw StageReceiptFailure(completed: "claim_consumed", failed: "launch_preparation", claim: "consumed",
            launch: "not_invoked", ownership: "unknown", terminal: "unknown", cleanup: "not_needed", primary: primary)
    }
    return try await action(claimNumber)
}
let receiptErrnoAllowlist: Set<Int32> = [EACCES, EEXIST, EFBIG, EINTR, EINVAL, EIO, ELOOP,
                                           EMFILE, ENFILE, ENOENT, ENOMEM, ENOSPC, EROFS]
func receiptErrorCode(_ value: Int32) -> String {
    switch value {
    case EACCES: return "permission_denied"
    case EEXIST: return "already_exists"
    case EFBIG: return "file_too_large"
    case EINTR: return "interrupted"
    case EINVAL: return "invalid_operation"
    case EIO: return "io_error"
    case ELOOP: return "link_rejected"
    case EMFILE, ENFILE: return "descriptor_limit"
    case ENOENT: return "not_found"
    case ENOMEM: return "memory_unavailable"
    case ENOSPC: return "storage_full"
    case EROFS: return "read_only"
    default: return "unknown"
    }
}

final class ExitCodeBox: @unchecked Sendable {
    private let lock = NSLock()
    private var code: Int32 = 1
    func set(_ value: Int32) { lock.lock(); code = value; lock.unlock() }
    func get() -> Int32 { lock.lock(); defer { lock.unlock() }; return code }
}

func runAsyncCommandPumpingMainRunLoop(_ operation: @escaping @Sendable () async -> Int32) -> Int32 {
    guard Thread.isMainThread else { return 1 }
    let finished = DispatchSemaphore(value: 0)
    let result = ExitCodeBox()
    Task.detached {
        result.set(await operation())
        finished.signal()
    }
    while finished.wait(timeout: .now() + .milliseconds(5)) == .timedOut {
        _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.005))
    }
    return result.get()
}

struct OfflineRequest {
    let scope: String
    init(_ object: JSON) throws {
        let expected: Set<String> = ["schema", "mode", "scope", "route_selected", "review_bound", "settings_proof", "synthetic", "scenario"]
        guard Set(object.keys) == expected,
              strictJSONInteger(object["schema"]) == 1,
              object["mode"] as? String == "offline", object["scope"] as? String == "pid-window-v1",
              object["route_selected"] as? Bool == false,
              object["review_bound"] as? Bool == false,
              object["settings_proof"] as? String == "unknown",
              object["synthetic"] as? Bool == true,
              let scenario = object["scenario"] as? String,
              ["valid-synthetic", "wrong-pid", "missing-start", "wrong-executable", "signal-close", "nonzero-close", "pid-reuse",
               "edge-order", "release-failed", "wrong-window-owner", "replaced-window", "stale-capture",
               "deadline", "deadline-cleanup", "start-identity-cleanup-failed", "permission-denied", "second-after-failure",
               "bounded-capture-timeout"].contains(scenario) else { throw HarnessError.unsafeRequest }
        self.scope = "pid-window-v1"
        self.scenario = scenario
    }
    let scenario: String
}

func receipt(_ request: OfflineRequest, process: ChildProcessBoundary,
             events: EventBoundary, capture: CaptureBoundary,
             permission: PermissionBoundary, clock: MonotonicBoundary) -> JSON {
    let child = process.terminal()
    let edgeReceipts = events.edges()
    let windows = capture.snapshots()
    let permitted = permission.availableWithoutPrompt()
    let elapsed = clock.elapsedNanos()
    let expectedPID: Int32 = 101
    let blocker: String
    if !child.cleanupConfirmed { blocker = "child-cleanup-unconfirmed" }
    else if !permitted { blocker = "permission-unavailable" }
    else if request.scenario == "bounded-capture-timeout" { blocker = "session-deadline" }
    else if child.pid != expectedPID || child.startToken == 0 || child.executablePath != "/Applications/RetroArch.app/Contents/MacOS/RetroArch" { blocker = "process-identity-mismatch" }
    else if child.timedOut || child.terminationReason != "exit" || child.terminationStatus != 0 { blocker = "abnormal-child-close" }
    else if elapsed > 120_000_000_000 { blocker = "session-deadline" }
    else if request.scenario == "second-after-failure" { blocker = "second-session-prohibited" }
    else if edgeReceipts.map(\.edge) != [.enterDown, .enterUp, .dDown, .dUp] || edgeReceipts.contains(where: { $0.targetPID != expectedPID || $0.targetStartToken != child.startToken }) { blocker = "event-edge-order-or-target" }
    else if edgeReceipts[1].timestampNanos < edgeReceipts[0].timestampNanos || edgeReceipts[3].timestampNanos < edgeReceipts[2].timestampNanos || edgeReceipts[1].timestampNanos - edgeReceipts[0].timestampNanos > 1_000_000_000 || edgeReceipts[3].timestampNanos - edgeReceipts[2].timestampNanos > 1_000_000_000 { blocker = "event-hold-bound" }
    else if edgeReceipts[1].released == false || edgeReceipts[3].released == false { blocker = "unreleased-key" }
    else if windows.count != 2 || windows.contains(where: { $0.ownerPID != expectedPID || $0.ownerStartToken != child.startToken || !$0.onScreen || !$0.sameRetainedWindow || !$0.fresh }) || windows[0].windowID != windows[1].windowID { blocker = "window-or-capture-identity" }
    else { blocker = "offline-synthetic" }
    return ["schema": "child-offline-receipt.v1", "provenance": "offline-synthetic",
            "scope": request.scope, "outcome": "decision-required",
            "blocker": blocker,
            "activity": ["native_calls": 0, "launches": 0, "key_events": 0, "captures": 0],
            "focus": "unknown", "window_capture": "synthetic-only", "app_terminal": "synthetic-only",
            "settings_proof": "unknown", "acceptance_eligible": false]
}

func uniqueFlatKeys(_ data: Data) -> Bool {
    let bytes = [UInt8](data); var depth = 0; var keys = Set<String>(); var i = 0
    while i < bytes.count {
        if bytes[i] == 0x7b { depth += 1; i += 1; continue }
        if bytes[i] == 0x7d { depth -= 1; if depth < 0 { return false }; i += 1; continue }
        if bytes[i] != 0x22 { i += 1; continue }
        let start = i; i += 1; var escaped = false
        while i < bytes.count {
            if escaped { escaped = false; i += 1; continue }
            if bytes[i] == 0x5c { escaped = true; i += 1; continue }
            if bytes[i] == 0x22 { break }
            i += 1
        }
        guard i < bytes.count else { return false }
        let end = i; i += 1; var look = i
        while look < bytes.count && [UInt8(0x20), 0x09, 0x0a, 0x0d].contains(bytes[look]) { look += 1 }
        if depth == 1 && look < bytes.count && bytes[look] == 0x3a {
            let raw = bytes[(start + 1)..<end]
            guard !raw.contains(0x5c), let key = String(bytes: raw, encoding: .utf8), keys.insert(key).inserted else { return false }
        }
    }
    return depth == 0
}

func readPrivate(_ path: String) throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { throw HarnessError.unsafeRequest }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_nlink == 1, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o600,
          info.st_size >= 0, info.st_size <= 2 * 1024 * 1024 else { throw HarnessError.unsafeRequest }
    var result = Data(); var chunk = [UInt8](repeating: 0, count: 65536)
    while true {
        let n = read(fd, &chunk, chunk.count)
        if n == 0 { break }
        guard n > 0, result.count + n <= 2 * 1024 * 1024 else { throw HarnessError.unsafeRequest }
        result.append(contentsOf: chunk.prefix(n))
    }
    guard uniqueFlatKeys(result) else { throw HarnessError.unsafeRequest }
    return result
}

func privateCaptureDispatchHeld() -> Bool {
    let path = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        .appendingPathComponent(".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-28-REMEDY.json").path
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return true }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_nlink == 1, info.st_size > 0, info.st_size <= 256 * 1024 else { return true }
    var bytes = Data(); var chunk = [UInt8](repeating: 0, count: 8192)
    while true {
        let count = read(fd, &chunk, chunk.count)
        if count == 0 { break }
        guard count > 0, bytes.count + count <= 256 * 1024 else { return true }
        bytes.append(contentsOf: chunk.prefix(count))
    }
    let remedyFields: Set<String> = ["schema", "status", "native_dispatch", "acceptance_eligible",
        "source_commit", "source_set_sha256", "source_archive_manifest_sha256", "source_archive_complete",
        "source_files", "contract_transcript_sha256", "reviews", "runtime_blockers",
        "historical_preservation", "preserved_requirements", "new_public_roster"]
    guard uniqueFlatKeys(bytes),
          let record = try? JSONSerialization.jsonObject(with: bytes) as? JSON else { return true }
    let status = record["status"] as? String
    guard Set(record.keys) == remedyFields,
          record["schema"] as? String == "phase9-capture-remedy.v1",
          status == "offline-remedy-blocked" || status == "offline-remedy-reviewed",
          record["native_dispatch"] as? String == "hold",
          (record["acceptance_eligible"] as? Bool) == false else { return true }
    // This plan has no native unlock state. Even a well-formed offline record stays held.
    return true
}

func readSuccessorEvidence(_ relative: String, root: URL, cap: Int = 32 * 1024 * 1024) -> Data? {
    guard !relative.hasPrefix("/"), !relative.contains("\\"), cap > 0,
          !relative.split(separator: "/", omittingEmptySubsequences: false).contains(".."),
          !relative.split(separator: "/", omittingEmptySubsequences: false).contains("."),
          !relative.split(separator: "/", omittingEmptySubsequences: false).contains("") else { return nil }
    let parts = relative.split(separator: "/").map(String.init)
    guard !parts.isEmpty else { return nil }
    var directory = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard directory >= 0 else { return nil }
    for component in parts.dropLast() {
        let next = openat(directory, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        _ = close(directory)
        guard next >= 0 else { return nil }
        directory = next
    }
    defer { _ = close(directory) }
    let fd = openat(directory, parts[parts.count - 1], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return nil }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o022) == 0,
          info.st_size >= 0, info.st_size <= cap else { return nil }
    var raw = Data(); var chunk = [UInt8](repeating: 0, count: 65536)
    while true {
        let count = read(fd, &chunk, chunk.count)
        if count == 0 { break }
        guard count > 0, raw.count + count <= cap else { return nil }
        raw.append(contentsOf: chunk.prefix(count))
    }
    return raw
}

func privateSuccessorClearanceMatches(requestPath: String, diagnostic: Bool = false) -> Bool {
    let expectedClearancePath = ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-CLEARANCE.json"
    func reject(_ stage: String) -> Bool {
        if diagnostic { fputs("FAIL successor-clearance stage=\(stage)\n", stderr) }
        return false
    }
    guard let requestRaw = try? readPrivate(requestPath), uniqueFlatKeys(requestRaw),
          let request = try? JSONSerialization.jsonObject(with: requestRaw) as? JSON,
          request["schema"] as? String == "genewhip-private-route-request.v2",
          Set(request.keys) == Set(["schema", "policy", "batch_id", "sequence", "first_audit_sha256",
            "private_root", "config", "app", "module", "fixture", "claim_root", "reservation_root",
            "reservation_owner", "reservation_token", "authority", "decision", "expected",
            "dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"]),
          let requestExpected = request["expected"] as? JSON,
          Set(requestExpected.keys) == Set(["app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
            "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
            "authority_sha256", "review_sha256", "readiness_sha256", "portable_marker_sha256",
            "source_sha256", "readiness_path", "review_path"]),
          requestExpected["readiness_path"] as? String == ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-READINESS.json",
          requestExpected["review_path"] as? String == ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-REVIEW.md",
          (request["runtime_dispatch"] as? [String]) == ["prelaunch", "runtime", "action-refresh"],
          let clearancePath = request["dispatch_clearance_path"] as? String,
          let expectedSHA = request["dispatch_clearance_sha256"] as? String,
          expectedSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          !clearancePath.hasPrefix("/"), !clearancePath.split(separator: "/").contains("..") else { return reject("request-or-clearance") }
    guard clearancePath == expectedClearancePath else { return reject("clearance-path") }
    var currentDirectory = [CChar](repeating: 0, count: Int(PATH_MAX))
    guard getcwd(&currentDirectory, currentDirectory.count) != nil else { return reject("project-root") }
    let projectRoot = URL(fileURLWithPath: String(cString: currentDirectory), isDirectory: true)
    let clearanceURL = projectRoot.appendingPathComponent(clearancePath)
    guard clearanceURL.path.hasPrefix(projectRoot.path + "/"),
          let raw = readSuccessorEvidence(clearancePath, root: projectRoot, cap: 256 * 1024),
          SHA256.hash(data: raw).map({ String(format: "%02x", $0) }).joined() == expectedSHA,
          uniqueFlatKeys(raw), let record = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          Set(record.keys) == Set(["schema", "source_map", "source_commit", "source_archive", "controller",
            "build_manifest", "transcript", "code_review", "security_review", "coverage_review", "d21_policy",
            "d22_authority", "config_policy", "status", "acceptance_eligible", "runtime"]),
          record["schema"] as? String == "phase9-private-dispatch-clearance.v1",
          record["status"] as? String == "conditional-launch-only", record["acceptance_eligible"] as? Bool == false,
          let runtime = record["runtime"] as? JSON, Set(runtime.keys) == Set(["permission", "child", "window", "session", "native_activity"]),
          runtime["permission"] as? String == "not-observed", runtime["child"] as? String == "not-observed",
          runtime["window"] as? String == "not-observed", runtime["session"] as? String == "not-observed",
          runtime["native_activity"] as? String == "not-observed",
          let sourceCommit = record["source_commit"] as? String,
          sourceCommit.range(of: "^[0-9a-f]{40,64}$", options: .regularExpression) != nil,
          let sourceMap = record["source_map"] as? [JSON], !sourceMap.isEmpty, sourceMap.count <= 64 else { return reject("clearance-schema-or-runtime") }
    var evidenceBytes: [String: Data] = [:]
    for field in ["source_archive", "controller", "build_manifest", "transcript", "code_review",
                  "security_review", "coverage_review", "d21_policy", "d22_authority", "config_policy"] {
        guard let evidence = record[field] as? JSON, Set(evidence.keys) == Set(["path", "sha256"]),
              let path = evidence["path"] as? String, !path.hasPrefix("/"),
              !path.split(separator: "/").contains(".."), let hash = evidence["sha256"] as? String,
              hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { return reject("evidence-schema") }
        let url = projectRoot.appendingPathComponent(path)
        guard url.path.hasPrefix(projectRoot.path + "/"),
              let evidenceRaw = readSuccessorEvidence(path, root: projectRoot),
              SHA256.hash(data: evidenceRaw).map({ String(format: "%02x", $0) }).joined() == hash else { return reject("evidence-bytes") }
        evidenceBytes[field] = evidenceRaw
    }
    var currentSources: [String: String] = [:]
    for item in sourceMap {
        guard Set(item.keys) == Set(["path", "sha256"]), let path = item["path"] as? String,
              !path.hasPrefix("/"), !path.split(separator: "/").contains(".."),
              let hash = item["sha256"] as? String else { return reject("source-entry") }
        let url = projectRoot.appendingPathComponent(path)
        guard url.path.hasPrefix(projectRoot.path + "/"),
              let sourceRaw = readSuccessorEvidence(path, root: projectRoot),
              SHA256.hash(data: sourceRaw).map({ String(format: "%02x", $0) }).joined() == hash else { return reject("current-source") }
        currentSources[path] = hash
    }
    guard currentSources.count == sourceMap.count else { return reject("source-map-duplicates") }
    let canonicalSourcePaths: Set<String> = [
        "scripts/evidence/libretro_route.py",
        "scripts/evidence/phase5_process.py",
        "scripts/evidence/retroarch_child_result.py",
        "scripts/evidence/retroarch_desktop.py",
        "scripts/evidence/retroarch_recovery.py",
        "tests/evidence/retroarch_child_contract.py",
        "tests/evidence/retroarch_desktop_contract.py",
        "tests/evidence/retroarch_recovery_contract.py",
        "tests/fixtures/libretro_admission.py",
        "tests/macos/retroarch_child_harness.swift",
    ]
    guard Set(currentSources.keys) == canonicalSourcePaths else { return reject("source-roster") }
    guard let archiveRaw = evidenceBytes["source_archive"],
          let archiveRecord = try? JSONSerialization.jsonObject(with: archiveRaw) as? JSON,
          Set(archiveRecord.keys) == Set(["schema", "source_commit", "source_set_sha256", "files", "manifest_complete"]),
          archiveRecord["schema"] as? String == "private-source-preservation.v1",
          archiveRecord["manifest_complete"] as? Bool == true,
          archiveRecord["source_commit"] as? String == sourceCommit,
          let sourceSetSHA = archiveRecord["source_set_sha256"] as? String,
          sourceSetSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          let archivedFiles = archiveRecord["files"] as? [JSON], archivedFiles.count == currentSources.count,
          let archivePath = (record["source_archive"] as? JSON)?["path"] as? String else { return reject("archive-schema") }
    var archivedSources: [String: String] = [:]
    let archiveRoot = projectRoot.appendingPathComponent(archivePath).deletingLastPathComponent()
    for item in archivedFiles {
        guard let path = item["path"] as? String, !path.hasPrefix("/"),
              !path.split(separator: "/", omittingEmptySubsequences: false).contains(".."),
              let hash = item["sha256"] as? String,
              let byteCount = strictJSONInteger(item["byte_count"]), byteCount >= 0,
              let archivedRaw = readSuccessorEvidence(path, root: archiveRoot), archivedRaw.count == byteCount,
              SHA256.hash(data: archivedRaw).map({ String(format: "%02x", $0) }).joined() == hash,
              currentSources[path] == hash else { return reject("archive-source-bytes") }
        archivedSources[path] = hash
    }
    guard archivedSources == currentSources,
          // Match Python's json.dumps(..., sort_keys=True) canonical bytes. Swift's
          // default escapes `/`, which changes the source-set digest for nested paths.
          let archiveInventory = try? JSONSerialization.data(withJSONObject: archivedFiles,
              options: [.sortedKeys, .withoutEscapingSlashes]),
          SHA256.hash(data: archiveInventory).map({ String(format: "%02x", $0) }).joined() == sourceSetSHA,
          let buildRaw = evidenceBytes["build_manifest"],
          let build = try? JSONSerialization.jsonObject(with: buildRaw) as? JSON,
          (build["source_before_sha256"] as? [String: String]) == currentSources,
          (build["source_after_sha256"] as? [String: String]) == currentSources,
          build["binary_sha256"] as? String == record["controller"].flatMap({ ($0 as? JSON)?["sha256"] as? String }) else { return reject("archive-source-set-or-build-join") }
    let transcript = evidenceBytes["transcript"] ?? Data()
    guard let transcriptText = String(data: transcript, encoding: .utf8),
          transcriptText.contains("Ran "), transcriptText.contains("OK"),
          !transcriptText.contains("FAILED"), !transcriptText.contains("ERROR") else { return reject("contract-transcript") }
    let controllerSHA = (record["controller"] as? JSON)?["sha256"] as? String ?? ""
    let buildManifestSHA = (record["build_manifest"] as? JSON)?["sha256"] as? String ?? ""
    let transcriptSHA = (record["transcript"] as? JSON)?["sha256"] as? String ?? ""
    let archiveManifestSHA = (record["source_archive"] as? JSON)?["sha256"] as? String ?? ""
    let reviewIdentity = ["source_commit": sourceCommit, "source_set_id": sourceSetSHA,
        "archive_manifest_sha256": archiveManifestSHA, "controller_sha256": controllerSHA,
        "controller_build_manifest_sha256": buildManifestSHA,
        "contract_transcript_sha256": transcriptSHA]
    for field in ["code_review", "security_review", "coverage_review"] {
        guard let raw = evidenceBytes[field], let review = String(data: raw, encoding: .utf8),
              privateSuccessorReviewPass(review, identity: reviewIdentity, sourceMap: currentSources) else { return reject("review-binding-" + field) }
    }
    guard let d22Path = (record["d22_authority"] as? JSON)?["path"] as? String,
          let d22Raw = evidenceBytes["d22_authority"],
          let canonicalD22 = readSuccessorEvidence(".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-25-AUTHORITY.json",
              root: projectRoot), d22Raw == canonicalD22, !d22Path.isEmpty else { return reject("d22-authority") }
    guard let d21Raw = evidenceBytes["d21_policy"],
          let canonicalD21 = readSuccessorEvidence(".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-22-AUTHORITY.json",
              root: projectRoot), d21Raw == canonicalD21 else { return reject("d21-policy") }
    guard let configRaw = evidenceBytes["config_policy"] else { return reject("config-missing") }
    let expectedConfig = privateSuccessorConfigBytes(projectRoot: projectRoot)
    if configRaw != expectedConfig {
        if diagnostic {
            let actualSHA = SHA256.hash(data: configRaw).map({ String(format: "%02x", $0) }).joined()
            let expectedSHA = SHA256.hash(data: expectedConfig).map({ String(format: "%02x", $0) }).joined()
            fputs("FAIL successor-clearance config-sha actual=\(actualSHA) expected=\(expectedSHA)\n", stderr)
        }
        return reject("config-content")
    }
    return true
}

func privateSuccessorControllerAdmissionProof(requestPath: String) -> JSON? {
    let before = NativeSessionCallSpy.snapshot()
    guard privateSuccessorClearanceMatches(requestPath: requestPath),
          NativeSessionCallSpy.snapshot() == before,
          let requestRaw = try? readPrivate(requestPath),
          let request = try? JSONSerialization.jsonObject(with: requestRaw) as? JSON,
          let clearancePath = request["dispatch_clearance_path"] as? String,
          let expected = request["expected"] as? JSON,
          let readinessPath = expected["readiness_path"] as? String,
          let readinessSHA = expected["readiness_sha256"] as? String,
          let reviewPath = expected["review_path"] as? String,
          let reviewSHA = expected["review_sha256"] as? String,
          let clearanceSHA = request["dispatch_clearance_sha256"] as? String,
          clearanceSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          !clearancePath.hasPrefix("/"), !clearancePath.split(separator: "/").contains("..") else { return nil }
    let projectRoot = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
    guard !readinessPath.hasPrefix("/"), !reviewPath.hasPrefix("/"),
          !readinessPath.split(separator: "/").contains(".."), !reviewPath.split(separator: "/").contains(".."),
          readinessSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          reviewSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          let readinessRaw = readSuccessorEvidence(readinessPath, root: projectRoot, cap: 256 * 1024),
          SHA256.hash(data: readinessRaw).map({ String(format: "%02x", $0) }).joined() == readinessSHA,
          let reviewRaw = readSuccessorEvidence(reviewPath, root: projectRoot, cap: 256 * 1024),
          SHA256.hash(data: reviewRaw).map({ String(format: "%02x", $0) }).joined() == reviewSHA,
          let clearanceRaw = readSuccessorEvidence(clearancePath, root: projectRoot, cap: 256 * 1024),
          let clearance = try? JSONSerialization.jsonObject(with: clearanceRaw) as? JSON,
          let controller = clearance["controller"] as? JSON,
          let controllerSHA = controller["sha256"] as? String,
          controllerSHA.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          fileSHA256(URL(fileURLWithPath: CommandLine.arguments[0])) == controllerSHA else { return nil }
    return ["schema": "phase9-private-controller-admission.v1",
        "request_sha256": SHA256.hash(data: requestRaw).map({ String(format: "%02x", $0) }).joined(),
        "dispatch_clearance_sha256": clearanceSHA, "controller_sha256": controllerSHA, "native_calls": 0,
        "acceptance_eligible": false]
}

func privateSuccessorCapabilityPreflight(requestPath: String, synthetic: Bool,
        permission: () throws -> (postEvents: Bool, screenCapture: Bool),
        nativeAdapterCall: Bool) -> JSON? {
    let callsBefore = NativeSessionCallSpy.snapshot()
    guard let admission = privateSuccessorControllerAdmissionProof(requestPath: requestPath),
          NativeSessionCallSpy.snapshot() == callsBefore,
          let raw = try? readPrivate(requestPath), uniqueFlatKeys(raw),
          let request = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          request["schema"] as? String == "genewhip-private-route-request.v2",
          let batchID = request["batch_id"] as? String,
          batchID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
          let sequence = strictJSONInteger(request["sequence"]), (1...2).contains(sequence),
          let expected = request["expected"] as? [String: String],
          let clearanceSHA = request["dispatch_clearance_sha256"] as? String,
          let controllerSHA = admission["controller_sha256"] as? String else { return nil }
    let base: JSON = ["schema": "private-native-dispatch-hold.v2", "policy": "D-22",
        "batch_id": batchID, "sequence": sequence, "request_sha256": admission["request_sha256"]!,
        "expected": expected, "dispatch_clearance_sha256": clearanceSHA,
        "controller_pid": Int(getpid()), "controller_sha256": controllerSHA,
        "native_calls": 0, "native_call_spy_delta": 0,
        "native_activity": ["permission_queries": 0, "launches": 0, "key_events": 0,
            "captures": 0, "global_process_queries": 0],
        "outcome": "no-go", "blocker": "capability-preflight-error",
        "synthetic": synthetic, "acceptance_eligible": false]
    let permissionValue: (postEvents: Bool, screenCapture: Bool)
    do { permissionValue = try permission() }
    catch {
        let delta = NativeSessionCallSpy.snapshot() - callsBefore
        guard delta == (nativeAdapterCall ? 1 : 0) else { return nil }
        var hold = base
        hold["native_call_spy_delta"] = delta
        hold["native_activity"] = ["permission_queries": nativeAdapterCall ? 1 : 0,
            "launches": 0, "key_events": 0, "captures": 0, "global_process_queries": 0]
        hold["blocker"] = "capability-preflight-error"
        return hold
    }
    let delta = NativeSessionCallSpy.snapshot() - callsBefore
    guard delta == (nativeAdapterCall ? 1 : 0) else { return nil }
    if permissionValue.postEvents && permissionValue.screenCapture {
        return ["schema": "phase9-private-successor-capability.v1", "batch_id": batchID,
            "sequence": sequence, "request_sha256": admission["request_sha256"]!,
            "dispatch_clearance_sha256": clearanceSHA, "controller_pid": Int(getpid()),
            "controller_sha256": controllerSHA, "permission_queries": nativeAdapterCall ? 1 : 0,
            "native_calls": 0, "native_call_spy_delta": delta,
            "post_events": true, "screen_capture": true, "outcome": "capability-available",
            "acceptance_eligible": false, "synthetic": synthetic]
    }
    var hold = base
    hold["native_call_spy_delta"] = delta
    hold["native_activity"] = ["permission_queries": nativeAdapterCall ? 1 : 0,
        "launches": 0, "key_events": 0, "captures": 0, "global_process_queries": 0]
    hold["blocker"] = "permission-unavailable"
    return hold
}

func privateSuccessorReviewPass(_ review: String, identity: [String: String],
                                sourceMap: [String: String]) -> Bool {
    guard review.hasPrefix("---\n"), let marker = review.range(of: "\n---\n") else { return false }
    let frontmatter = String(review[review.startIndex..<marker.lowerBound])
    let lines = frontmatter.split(separator: "\n").map(String.init)
    func uniqueLine(_ key: String, _ expected: String) -> Bool {
        let lines = frontmatter.split(separator: "\n").map(String.init).filter { $0.hasPrefix(key + ":") }
        return lines.count == 1 && lines[0] == expected
    }
    guard uniqueLine("verdict", "verdict: PASS"), uniqueLine("high", "high: 0"),
          uniqueLine("critical", "critical: 0"), uniqueLine("native_activity", "native_activity: none") else {
        return false
    }
    for (key, value) in identity where !uniqueLine(key, "\(key): \(value)") { return false }
    let sections = lines.enumerated().filter { $0.element == "reviewed_source_sha256:" }
    guard sections.count == 1 else { return false }
    var found: [String: String] = [:]
    for line in lines.dropFirst(sections[0].offset + 1) {
        if !line.hasPrefix("  ") { break }
        guard !line.hasPrefix("   ") else { return false }
        let entry = line.dropFirst(2)
        guard let entrySeparator = entry.firstIndex(of: ":"),
              entry[..<entrySeparator].range(of: "^[A-Za-z0-9_./-]+$", options: .regularExpression) != nil else { return false }
        let path = String(entry[..<entrySeparator])
        let hash = String(entry[entry.index(after: entrySeparator)...].dropFirst())
        guard hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              found[path] == nil else { return false }
        found[path] = hash
    }
    return !found.isEmpty && found == sourceMap
}

func privateSuccessorConfigBytes(projectRoot: URL) -> Data {
    let configRoot = projectRoot.appendingPathComponent("build/phase9-private-retroarch/batch-config-policy",
        isDirectory: true).path
    let rows = [
        "# D-22 private route: all configured writable paths are owned by this run.",
        "input_driver = \"cocoa\"", "input_player1_start = \"enter\"", "input_player1_right = \"d\"",
        "input_enable_hotkey_btn = \"nul\"", "input_pause_toggle = \"nul\"",
        "input_menu_toggle = \"nul\"", "input_exit_emulator = \"nul\"",
        "rgui_config_directory = \"\(configRoot)/overrides\"",
        "input_remapping_directory = \"\(configRoot)/remaps\"",
        "joypad_autoconfig_dir = \"\(configRoot)/autoconfig\"",
        "savefile_directory = \"\(configRoot)/savefiles\"",
        "savestate_directory = \"\(configRoot)/states\"",
        "system_directory = \"\(configRoot)/system\"",
        "screenshot_directory = \"\(configRoot)/screenshots\"",
        "cache_directory = \"\(configRoot)/cache\"",
        "playlist_directory = \"\(configRoot)/playlists\"",
        "recording_config_directory = \"\(configRoot)/recordings\"",
        "recording_output_directory = \"\(configRoot)/recordings\"",
        "cheat_database_path = \"\(configRoot)/cheats/cheats.cfg\"",
        "content_history_path = \"\(configRoot)/history/content-history.lpl\"",
        "core_options_path = \"\(configRoot)/core-options/core-options.cfg\"",
        "log_dir = \"\(configRoot)/logs\"",
        "input_autodetect_enable = \"false\"", "input_remap_binds_enable = \"false\"",
        "config_save_on_exit = \"false\"", "remap_save_on_exit = \"false\""
    ]
    return Data((rows.joined(separator: "\n") + "\n").utf8)
}

func closeReceiptDescriptor(_ fd: Int32, operation: ReceiptOperation) -> JSON? {
    guard close(fd) != 0 else { return nil }
    let e = errno
    return ["operation": operation.rawValue, "error_code": receiptErrorCode(e),
            "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()]
}

func writeExclusive(_ value: JSON, _ path: String,
                    inject: ((ReceiptOperation) throws -> Void)? = nil,
                    writeCall: ((Int32, UnsafeRawPointer, Int) throws -> Int)? = nil) throws {
    let bytes = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    guard bytes.count <= 2 * 1024 * 1024 else {
        throw ReceiptWriteFailure(operation: .write, code: "file_too_large", errnoValue: nil, output: .absent)
    }
    let target = URL(fileURLWithPath: path).standardizedFileURL
    let name = target.lastPathComponent
    guard !name.isEmpty, name != ".", name != ".." else {
        throw ReceiptWriteFailure(operation: .openExclusive, code: "invalid_operation", errnoValue: nil, output: .absent)
    }
    var dirFD: Int32 = -1
    do { try inject?(.openExclusive) } catch let failure as ReceiptWriteFailure { throw failure }
    dirFD = open(target.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard dirFD >= 0 else {
        let e = errno; throw ReceiptWriteFailure(operation: .openExclusive, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .absent)
    }
    var dirInfo = stat()
    guard fstat(dirFD, &dirInfo) == 0, (dirInfo.st_mode & S_IFMT) == S_IFDIR,
          dirInfo.st_uid == getuid(), (dirInfo.st_mode & 0o777) == 0o700 else {
        let e = errno == 0 ? EACCES : errno
        let secondary = closeReceiptDescriptor(dirFD, operation: .directoryClose).map { [$0] } ?? []
        throw ReceiptWriteFailure(operation: .openExclusive, code: receiptErrorCode(e),
            errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .absent, secondary: secondary)
    }
    let fd = openat(dirFD, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
    guard fd >= 0 else {
        let e = errno
        let secondary = closeReceiptDescriptor(dirFD, operation: .directoryClose).map { [$0] } ?? []
        throw ReceiptWriteFailure(operation: .openExclusive, code: receiptErrorCode(e),
            errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .absent, secondary: secondary)
    }
    var fileInfo = stat()
    guard fstat(fd, &fileInfo) == 0, (fileInfo.st_mode & S_IFMT) == S_IFREG,
          fileInfo.st_nlink == 1, fileInfo.st_uid == getuid(), (fileInfo.st_mode & 0o777) == 0o600 else {
        let e = errno == 0 ? EACCES : errno
        var secondary: [JSON] = []
        if let issue = closeReceiptDescriptor(fd, operation: .fileClose) { secondary.append(issue) }
        if unlinkat(dirFD, name, 0) != 0 {
            let unlinkErrno = errno
            secondary.append(["operation": ReceiptOperation.cleanupObservation.rawValue,
                              "error_code": receiptErrorCode(unlinkErrno),
                              "errno": receiptErrnoAllowlist.contains(unlinkErrno) ? unlinkErrno : NSNull()])
        } else if fsync(dirFD) != 0 {
            let syncErrno = errno
            secondary.append(["operation": ReceiptOperation.directorySync.rawValue,
                              "error_code": receiptErrorCode(syncErrno),
                              "errno": receiptErrnoAllowlist.contains(syncErrno) ? syncErrno : NSNull()])
        }
        if let issue = closeReceiptDescriptor(dirFD, operation: .directoryClose) { secondary.append(issue) }
        throw ReceiptWriteFailure(operation: .openExclusive, code: receiptErrorCode(e),
            errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .absent, secondary: secondary)
    }
    var currentOperation: ReceiptOperation = .write
    var outputState: ReceiptOutputState = .incomplete
    var fileDescriptorOpen = true
    do {
        try bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { throw ReceiptWriteFailure(operation: .write, code: "invalid_operation", errnoValue: nil, output: .incomplete) }
            var offset = 0
            while offset < bytes.count {
                do { try inject?(.write) } catch let failure as ReceiptWriteFailure { throw failure }
                let n: Int
                do { n = try writeCall?(fd, base.advanced(by: offset), bytes.count - offset) ??
                    Darwin.write(fd, base.advanced(by: offset), bytes.count - offset) }
                catch let failure as ReceiptWriteFailure { throw failure }
                catch { throw ReceiptWriteFailure(operation: .write, code: "io_error", errnoValue: EIO, output: .incomplete) }
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else {
                    let e = n == 0 ? EIO : errno
                    throw ReceiptWriteFailure(operation: .write, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .incomplete)
                }
                offset += n
            }
        }
        currentOperation = .fileSync
        try inject?(.fileSync)
        guard fsync(fd) == 0 else { let e = errno; throw ReceiptWriteFailure(operation: .fileSync, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .incomplete) }
        currentOperation = .fileClose
        try inject?(.fileClose)
        let closeResult = close(fd) // Never retry close: the descriptor may already have been reused.
        fileDescriptorOpen = false
        guard closeResult == 0 else { let e = errno; throw ReceiptWriteFailure(operation: .fileClose, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .unknown) }
        currentOperation = .directorySync
        try inject?(.directorySync)
        guard fsync(dirFD) == 0 else { let e = errno; throw ReceiptWriteFailure(operation: .directorySync, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: .unknown) }
        outputState = .durable
    } catch let failure as ReceiptWriteFailure {
        var secondary = failure.secondary
        if fileDescriptorOpen {
            let closeResult = close(fd) // Do not retry: close may have released the descriptor.
            fileDescriptorOpen = false
            if closeResult != 0 {
                let e = errno
                secondary.append(["operation": ReceiptOperation.fileClose.rawValue,
                                  "error_code": receiptErrorCode(e),
                                  "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
            }
        }
        // Cleanup only the inode created by this invocation; a colliding or replaced name is untouched.
        if outputState != .durable {
            var named = stat()
            if fstatat(dirFD, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
                named.st_dev == fileInfo.st_dev && named.st_ino == fileInfo.st_ino {
                if unlinkat(dirFD, name, 0) != 0 {
                    let e = errno
                    secondary.append(["operation": ReceiptOperation.directorySync.rawValue,
                                      "error_code": receiptErrorCode(e),
                                      "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
                } else if fsync(dirFD) != 0 {
                    let e = errno
                    secondary.append(["operation": ReceiptOperation.directorySync.rawValue,
                                      "error_code": receiptErrorCode(e),
                                      "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
                }
            }
        }
        if close(dirFD) != 0 {
            let e = errno
            secondary.append(["operation": ReceiptOperation.directoryClose.rawValue,
                              "error_code": receiptErrorCode(e),
                              "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
        }
        throw ReceiptWriteFailure(operation: failure.operation, code: failure.code, errnoValue: failure.errnoValue,
                                  output: failure.output, secondary: secondary)
    } catch {
        let primaryErrno = errno
        let primary = ReceiptWriteFailure(operation: currentOperation, code: receiptErrorCode(primaryErrno),
            errnoValue: receiptErrnoAllowlist.contains(primaryErrno) ? primaryErrno : nil, output: outputState)
        var secondary: [JSON] = []
        if fileDescriptorOpen {
            let closeResult = close(fd)
            fileDescriptorOpen = false
            if closeResult != 0 {
                let e = errno
                secondary.append(["operation": ReceiptOperation.fileClose.rawValue,
                                  "error_code": receiptErrorCode(e),
                                  "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
            }
        }
        var named = stat()
        if fstatat(dirFD, name, &named, AT_SYMLINK_NOFOLLOW) == 0 && named.st_dev == fileInfo.st_dev && named.st_ino == fileInfo.st_ino {
            if unlinkat(dirFD, name, 0) != 0 {
                let e = errno
                secondary.append(["operation": ReceiptOperation.directorySync.rawValue,
                                  "error_code": receiptErrorCode(e),
                                  "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
            } else if fsync(dirFD) != 0 {
                let e = errno
                secondary.append(["operation": ReceiptOperation.directorySync.rawValue,
                                  "error_code": receiptErrorCode(e),
                                  "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
            }
        }
        if close(dirFD) != 0 {
            let e = errno
            secondary.append(["operation": ReceiptOperation.directoryClose.rawValue,
                              "error_code": receiptErrorCode(e),
                              "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()])
        }
        throw ReceiptWriteFailure(operation: primary.operation, code: primary.code, errnoValue: primary.errnoValue,
                                  output: primary.output, secondary: secondary)
    }
    do { try inject?(.directoryClose) } catch let failure as ReceiptWriteFailure {
        let result = close(dirFD)
        guard result != 0 else { throw failure }
        let e = errno
        let closeFailure = ["operation": ReceiptOperation.directoryClose.rawValue,
                            "error_code": receiptErrorCode(e),
                            "errno": receiptErrnoAllowlist.contains(e) ? e : NSNull()] as JSON
        throw ReceiptWriteFailure(operation: failure.operation, code: failure.code,
            errnoValue: failure.errnoValue, output: failure.output,
            secondary: failure.secondary + [closeFailure])
    }
    guard close(dirFD) == 0 else { let e = errno; throw ReceiptWriteFailure(operation: .directoryClose, code: receiptErrorCode(e), errnoValue: receiptErrnoAllowlist.contains(e) ? e : nil, output: outputState) }
}

func stageFailureRecord(sequence: Int, failure: ReceiptWriteFailure,
                        completed: String = "claim_consumed", failed: String = "launch_attempt_persist",
                        claim: String = "consumed", launch: String = "unknown",
                        ownership: String = "unknown", terminal: String = "unknown",
                        cleanup: String = "unknown", provenance: String = "offline-synthetic",
                        synthetic: Bool = true) -> JSON {
    ["schema": "child-stage-failure.v1", "provenance": provenance,
     "sequence": sequence, "claim_observation": claim, "completed_stage": completed,
     "failed_stage": failed, "failed_operation": failure.operation.rawValue,
     "error_code": failure.code, "errno": failure.errnoValue as Any? ?? NSNull(),
     "output_state": failure.output.rawValue, "launch_state": launch,
     "ownership_state": ownership, "terminal_state": terminal, "cleanup_state": cleanup,
     "secondary_diagnostics": failure.secondary, "synthetic": synthetic, "acceptance_eligible": false]
}

func offlineReceiptFaultContract(rootPath: String) async -> Int32 {
    let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
    var directoryInfo = stat()
    let directoryFD = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard directoryFD >= 0 else { fputs("FAIL receipt-fault:root-unavailable\n", stderr); return 2 }
    let safe = fstat(directoryFD, &directoryInfo) == 0 && (directoryInfo.st_mode & S_IFMT) == S_IFDIR &&
        directoryInfo.st_uid == getuid() && (directoryInfo.st_mode & 0o777) == 0o700
    _ = close(directoryFD)
    guard safe else { fputs("FAIL receipt-fault:unsafe-root\n", stderr); return 2 }
    let operations: [ReceiptOperation] = [.openExclusive, .write, .fileSync, .fileClose, .directorySync, .directoryClose]
    for (index, selected) in operations.enumerated() {
        let attemptPath = root.appendingPathComponent("synthetic-\(selected.rawValue).json").path
        let diagnosticPath = root.appendingPathComponent("stage-failure-\(selected.rawValue).json").path
        do {
            try writeExclusive(["schema": "child-launch-attempt.v1", "sequence": index + 1], attemptPath) { operation in
                if operation == selected {
                    let code = operation == .openExclusive ? "permission_denied" : "io_error"
                    let errorNumber = operation == .openExclusive ? EACCES : EIO
                    let state: ReceiptOutputState = operation == .openExclusive ? .absent :
                        (operation == .fileClose ? .unknown : (operation == .directoryClose ? .durable :
                         (operation == .directorySync ? .unknown : .incomplete)))
                    throw ReceiptWriteFailure(operation: operation, code: code, errnoValue: errorNumber, output: state)
                }
            }
            fputs("FAIL receipt-fault:injected-operation-did-not-fail\n", stderr)
            return 1
        } catch let failure as ReceiptWriteFailure {
            do { try writeExclusive(stageFailureRecord(sequence: index + 1, failure: failure), diagnosticPath) }
            catch let error as ReceiptWriteFailure {
                let names = (try? FileManager.default.contentsOfDirectory(atPath: root.path).sorted().joined(separator: ",")) ?? "unavailable"
                fputs("FAIL receipt-fault:diagnostic-write-failed-\(selected.rawValue)-\(error.operation.rawValue)-\(error.code)-\(names)\n", stderr); return 1
            }
            catch { fputs("FAIL receipt-fault:diagnostic-write-failed-\(selected.rawValue)-unknown\n", stderr); return 1 }
        } catch {
            fputs("FAIL receipt-fault:unexpected-error\n", stderr)
            return 1
        }
    }
    let stageRows: [(String, String, String, String, String, String)] = [
        ("claim_consumed", "launch_attempt_persist", "consumed", "not_invoked", "unknown", "unknown"),
        ("launch_attempt_persist", "launch_invoked", "consumed", "unknown", "unknown", "unknown"),
        ("launch_invoked", "ownership_persist", "consumed", "invoked", "unknown", "unknown"),
        ("ownership_persist", "session_complete", "consumed", "started", "confirmed", "unknown"),
        ("session_complete", "failure_report", "consumed", "started", "confirmed", "unknown"),
        ("failure_report", "controller_report", "consumed", "started", "confirmed", "unknown")
    ]
    for (index, row) in stageRows.enumerated() {
        let failure = ReceiptWriteFailure(operation: .fileSync, code: "io_error", errnoValue: EIO, output: .unknown,
                                          secondary: [["operation": ReceiptOperation.directoryClose.rawValue,
                                                       "error_code": "io_error", "errno": EIO]])
        let path = root.appendingPathComponent("stage-matrix-\(index + 1).json").path
        do {
            try writeExclusive(stageFailureRecord(sequence: index + 20, failure: failure,
                completed: row.0, failed: row.1, claim: row.2, launch: row.3,
                ownership: row.4, terminal: row.5), path)
        } catch {
            fputs("FAIL receipt-fault:stage-matrix-write-\(index + 1)\n", stderr)
            return 1
        }
    }
    let blockedAttempt = root.appendingPathComponent("blocked-launch-attempt.json").path
    guard FileManager.default.createFile(atPath: blockedAttempt, contents: Data("preserve".utf8),
                                         attributes: [.posixPermissions: 0o600]) else { return 1 }
    var blockedLaunchCalled = false
    do {
        try persistLaunchAttemptAndInvoke(["schema": "child-launch-attempt.v1", "sequence": 40], blockedAttempt) {
            blockedLaunchCalled = true
        }
        return 1
    } catch let stage as StageReceiptFailure {
        guard !blockedLaunchCalled, stage.failed == "launch_attempt_persist", stage.launch == "not_invoked",
              stage.primary.operation == .openExclusive else { return 1 }
        do { try writeExclusive(stageFailureRecord(sequence: 40, failure: stage),
                                root.appendingPathComponent("stage-prelaunch.json").path) }
        catch { return 1 }
    } catch { return 1 }
    var throwingLaunchCalled = false
    do {
        try persistLaunchAttemptAndInvoke(["schema": "child-launch-attempt.v1", "sequence": 41],
            root.appendingPathComponent("fake-launch-attempt.json").path) {
                throwingLaunchCalled = true
                throw HarnessError.processIdentity
            }
        return 1
    } catch let stage as StageReceiptFailure {
        guard throwingLaunchCalled, stage.failed == "launch_invoked", stage.launch == "invoked",
              stage.primary.operation == .processLaunch else { return 1 }
        do { try writeExclusive(stageFailureRecord(sequence: 41, failure: stage),
                                root.appendingPathComponent("stage-fake-launch.json").path) }
        catch { return 1 }
    } catch { return 1 }
    var successfulLaunchCalls = 0
    do {
        try persistLaunchAttemptAndInvoke(["schema": "child-launch-attempt.v1", "sequence": 42],
            root.appendingPathComponent("fake-success-attempt.json").path) { successfulLaunchCalls += 1 }
        guard successfulLaunchCalls == 1 else { return 1 }
    } catch { return 1 }
    var mismatchedClaimCallback = false
    do {
        _ = try runAfterClaim(sequence: 2, claimNumber: 1) { mismatchedClaimCallback = true; return true }
        return 1
    } catch let stage as StageReceiptFailure {
        guard !mismatchedClaimCallback, stage.failed == "launch_preparation",
              stage.primary.code == "claim_mismatch" else { return 1 }
        do { try writeExclusive(stageFailureRecord(sequence: 42, failure: stage),
                                root.appendingPathComponent("stage-claim-mismatch.json").path) }
        catch { return 1 }
    } catch { return 1 }
    var failedPreparationCallback = false
    do {
        _ = try runAfterClaim(sequence: 1, claimNumber: 1) { failedPreparationCallback = true; throw HarnessError.arguments }
        return 1
    } catch let stage as StageReceiptFailure {
        guard failedPreparationCallback, stage.failed == "launch_preparation",
              stage.primary.code == "launch_preparation_failed" else { return 1 }
        do { try writeExclusive(stageFailureRecord(sequence: 43, failure: stage),
                                root.appendingPathComponent("stage-prepare-failed.json").path) }
        catch { return 1 }
    } catch { return 1 }
    var fakeSessionCalls: [Int] = []
    let sequenceOutcome = await runSessionSequence(sequences: 1...2, run: { sequence in
        fakeSessionCalls.append(sequence)
        return try runAfterClaim(sequence: sequence, claimNumber: sequence) { throw HarnessError.arguments }
    }, shouldContinue: { (_: Int) in true })
    guard fakeSessionCalls == [1], sequenceOutcome.failedSequence == 1,
          sequenceOutcome.failure is StageReceiptFailure else { return 1 }
    let launchFailure = StageReceiptFailure(completed: "launch_attempt_persist", failed: "launch_invoked",
        claim: "consumed", launch: "invoked", ownership: "unknown", terminal: "unknown", cleanup: "unknown",
        primary: ReceiptWriteFailure(operation: .processLaunch, code: "process_failed", errnoValue: nil, output: .unknown))
    do {
        try writeExclusive(stageFailureRecord(sequence: 30, failure: launchFailure,
                                               provenance: "offline-synthetic", synthetic: true),
                           root.appendingPathComponent("stage-process-launch.json").path)
    } catch { fputs("FAIL receipt-fault:process-launch-stage\n", stderr); return 1 }
    let claimFailure = StageReceiptFailure(completed: "session_started", failed: "claim_observed",
        claim: "unknown", launch: "not_invoked", ownership: "unknown", terminal: "unknown", cleanup: "not_needed",
        primary: ReceiptWriteFailure(operation: .claimObservation, code: "claim_unavailable", errnoValue: nil, output: .unknown))
    do {
        try writeExclusive(stageFailureRecord(sequence: 31, failure: claimFailure),
                           root.appendingPathComponent("stage-claim-observation.json").path)
    } catch { fputs("FAIL receipt-fault:claim-observation-stage\n", stderr); return 1 }
    var shortWriteCalls = 0
    do {
        try writeExclusive(["fault": "short-write"], root.appendingPathComponent("io-fault-short.json").path,
                           writeCall: { fd, bytes, count in
            shortWriteCalls += 1
            return Darwin.write(fd, bytes, shortWriteCalls == 1 ? max(1, count / 2) : count)
        })
        guard shortWriteCalls >= 2 else { return 1 }
    } catch { fputs("FAIL receipt-fault:short-write-retry\n", stderr); return 1 }
    var interruptedWriteCalls = 0
    do {
        try writeExclusive(["fault": "interrupted-write"], root.appendingPathComponent("io-fault-eintr.json").path,
                           writeCall: { fd, bytes, count in
            interruptedWriteCalls += 1
            if interruptedWriteCalls == 1 { errno = EINTR; return -1 }
            return Darwin.write(fd, bytes, count)
        })
        guard interruptedWriteCalls >= 2 else { return 1 }
    } catch { fputs("FAIL receipt-fault:interrupted-write-retry\n", stderr); return 1 }
    do {
        try writeExclusive(["fault": "zero-write"], root.appendingPathComponent("io-fault-zero.json").path,
                           writeCall: { _, _, _ in 0 })
        fputs("FAIL receipt-fault:zero-write-accepted\n", stderr); return 1
    } catch let failure as ReceiptWriteFailure {
        guard failure.operation == .write, failure.code == "io_error", failure.output == .incomplete else { return 1 }
    } catch { return 1 }
    let successPath = root.appendingPathComponent("success.json").path
    do { try writeExclusive(["schema": "child-launch-attempt.v1", "sequence": 99], successPath) }
    catch { fputs("FAIL receipt-fault:success-write\n", stderr); return 1 }
    let collision = root.appendingPathComponent("collision.json")
    let sentinel = Data("preserve-existing".utf8)
    guard FileManager.default.createFile(atPath: collision.path, contents: sentinel, attributes: [.posixPermissions: 0o600]) else { return 1 }
    do {
        try writeExclusive(["schema": "child-launch-attempt.v1", "sequence": 100], collision.path)
        fputs("FAIL receipt-fault:collision-replaced\n", stderr); return 1
    } catch let failure as ReceiptWriteFailure {
        guard failure.operation == .openExclusive, failure.code == "already_exists",
              (try? Data(contentsOf: collision)) == sentinel else { return 1 }
    } catch { return 1 }
    let target = root.appendingPathComponent("symlink-target.json")
    let link = root.appendingPathComponent("symlink-collision.json")
    guard FileManager.default.createFile(atPath: target.path, contents: sentinel, attributes: [.posixPermissions: 0o600]) else { return 1 }
    do { try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target) } catch { return 1 }
    do {
        try writeExclusive(["schema": "child-launch-attempt.v1", "sequence": 101], link.path)
        return 1
    } catch let failure as ReceiptWriteFailure {
        guard failure.operation == .openExclusive, failure.code == "already_exists",
              (try? Data(contentsOf: target)) == sentinel, (try? link.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true else { return 1 }
    } catch { return 1 }
    do {
        try writeExclusive(["oversized": String(repeating: "x", count: 2 * 1024 * 1024)], root.appendingPathComponent("oversized.json").path)
        return 1
    } catch let failure as ReceiptWriteFailure {
        guard failure.code == "file_too_large", !FileManager.default.fileExists(atPath: root.appendingPathComponent("oversized.json").path) else { return 1 }
    } catch { return 1 }
    print("PASS receipt-fault rows=6 stages=6 launcher=prelaunch-blocked,launch-throw,launch-success post-claim-validation=typed session-sequence=stopped-after-first-failure secondary=preserved short-write=completed eintr=retried zero-write=rejected collision=preserved symlink=preserved oversized=rejected synthetic=true acceptance_eligible=false native_calls=0")
    return 0
}

enum PrivateNativeStage: String {
    case ownershipValidation = "ownership-validation"
    case windowSelection = "window-selection"
    case shareableContent = "shareable-content"
    case screenshotImage = "screenshot-image"
    case screenshotPreparation = "screenshot-preparation"
    case windowSnapshot = "window-snapshot"
    case normalClose = "normal-close"
    case finish = "child-finish"
    case blockingStartContract = "blocking-start-contract"
    case contentFilterInit = "content-filter-init"
    case streamConfigurationInit = "stream-configuration-init"
    case streamWidthSet = "stream-width-set"
    case streamHeightSet = "stream-height-set"
    case captureImageInvocation = "capture-image-invocation"
    case captureCallback = "capture-callback"
    case pngEncoding = "png-encoding"
    case pixelExtraction = "pixel-extraction"
    case cleanupDispatch = "cleanup-dispatch"
}

enum PrivateNativePhase: String {
    case startEntered = "start-entered"
    case startReturned = "start-returned"
    case callback = "callback"
    case deadline = "deadline"
    case entered = "entered"
    case returned = "returned"
    case skipped = "skipped"
}

final class PrivateStageDiagnostics {
    private struct AcceptedBlob {
        let eventIndex: Int
        let name: String
        let sha256: String
        let byteCount: Int
    }
    private struct FrozenIndex {
        let entries: [AcceptedBlob]
        let events: Int
        let calls: Int
        let pending: Int
        let failed: Bool
    }
    private let root: URL
    private let sequence: Int
    private let condition = NSCondition()
    private let writerQueue: DispatchQueue
    private var nextCallIndex = 0
    private var eventCount = 0
    private var pendingWrites = 0
    private var sealed = false
    private var failed = false
    private var accepted: [AcceptedBlob] = []
    private var frozen: FrozenIndex?
    private let maxCalls: Int
    private let maxEvents: Int
    private let synthetic: Bool
    private let writer: (JSON, URL) throws -> Void
    private let beforePublish: (JSON, URL) throws -> Void

    init(root: URL, sequence: Int, eventCap: Int = 320, callCap: Int = 64, synthetic: Bool = true,
         writer: @escaping (JSON, URL) throws -> Void = { record, path in
             try writeExclusive(record, path.path)
         }, beforePublish: @escaping (JSON, URL) throws -> Void = { _, _ in }) {
        self.root = root; self.sequence = sequence
        self.maxEvents = min(320, max(1, eventCap))
        self.maxCalls = min(64, max(1, callCap))
        self.synthetic = synthetic
        self.writer = writer
        self.beforePublish = beforePublish
        self.writerQueue = DispatchQueue(label: "org.genewhip.private-diagnostics-\(sequence)", qos: .utility)
    }

    func beginCall(_ stage: PrivateNativeStage) throws -> PrivateNativeCallBoundary {
        condition.lock(); defer { condition.unlock() }
        guard !sealed, !failed else { throw HarnessError.receipt }
        guard nextCallIndex < maxCalls else {
            failed = true; condition.broadcast(); throw HarnessError.receipt
        }
        nextCallIndex += 1
        return PrivateNativeCallBoundary(diagnostics: self, callIndex: nextCallIndex, stage: stage)
    }

    func isSealed() -> Bool {
        condition.lock(); defer { condition.unlock() }
        return sealed
    }

    func isActive() -> Bool {
        condition.lock(); defer { condition.unlock() }
        return !sealed && !failed
    }

    func isCompleteAndHealthy() -> Bool {
        condition.lock(); defer { condition.unlock() }
        return !sealed && !failed
    }

    func isQuiescent() -> Bool {
        condition.lock(); defer { condition.unlock() }
        return pendingWrites == 0
    }

    func waitUntilFlushed(deadline: UInt64) -> Bool {
        condition.lock(); defer { condition.unlock() }
        while pendingWrites > 0 && !sealed && !failed {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { return false }
            let remaining = Double(deadline - now) / 1_000_000_000
            _ = condition.wait(until: Date(timeIntervalSinceNow: min(remaining, 0.05)))
        }
        return pendingWrites == 0 && !sealed && !failed && DispatchTime.now().uptimeNanoseconds < deadline
    }

    func waitUntilFlushedAsync(deadline: UInt64) async -> Bool {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: self.waitUntilFlushed(deadline: deadline))
            }
        }
    }

    func record(stage: PrivateNativeStage, phase: PrivateNativePhase,
                callIndex: Int? = nil) throws {
        condition.lock()
        guard !sealed, !failed else { condition.unlock(); throw HarnessError.receipt }
        guard eventCount < maxEvents else {
            failed = true; condition.broadcast(); condition.unlock(); throw HarnessError.receipt
        }
        eventCount += 1
        let eventIndex = eventCount
        let timestamp = DispatchTime.now().uptimeNanoseconds
        pendingWrites += 1
        condition.unlock()
        let record: JSON = ["schema": "private-native-boundary.v1", "sequence": sequence,
            "event_index": eventIndex, "call_index": callIndex.map { $0 as Any } ?? NSNull(),
            "stage": stage.rawValue, "phase": phase.rawValue,
            "monotonic_timestamp_ns": timestamp,
            "synthetic": synthetic, "acceptance_eligible": false]
        // Blobs are private scratch until their completed bytes are committed to
        // the accepted index. No filesystem publication is needed under the lock.
        let blob = root.appendingPathComponent(".session-\(sequence)-native-boundary-\(eventIndex).blob")
        writerQueue.async { [self] in
            condition.lock()
            let mayWrite = !sealed && !failed
            condition.unlock()
            guard mayWrite else { finishWrite(failed: false); return }
            let entry: AcceptedBlob
            do {
                try ensurePrivateRoot()
                try writer(record, blob)
                let bytes = try readPrivate(blob.path)
                guard !bytes.isEmpty, bytes.count <= 2048,
                      let decoded = try JSONSerialization.jsonObject(with: bytes) as? JSON,
                      NSDictionary(dictionary: decoded).isEqual(to: record) else { throw HarnessError.receipt }
                let sha = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
                entry = AcceptedBlob(eventIndex: eventIndex, name: blob.lastPathComponent,
                                     sha256: sha, byteCount: bytes.count)
                // This test seam and all hashing/I/O are outside coordination.
                try beforePublish(record, blob)
            } catch {
                // A failed exclusive create may belong to somebody else. Never
                // remove its path; unaccepted scratch is outside every inventory.
                finishWrite(failed: true)
                return
            }
            condition.lock()
            let publish = !sealed && !failed
            if publish { accepted.append(entry) }
            pendingWrites = max(0, pendingWrites - 1)
            condition.broadcast()
            condition.unlock()
            if !publish { _ = Darwin.unlink(blob.path) }
        }
    }

    private func finishWrite(failed writeFailed: Bool) {
        condition.lock()
        if writeFailed && !sealed { failed = true }
        pendingWrites = max(0, pendingWrites - 1)
        condition.broadcast()
        condition.unlock()
    }

    func recordBestEffort(stage: PrivateNativeStage, phase: PrivateNativePhase) {
        try? record(stage: stage, phase: phase)
    }

    func seal() {
        condition.lock()
        if !sealed {
            sealed = true
            frozen = FrozenIndex(entries: accepted, events: eventCount, calls: nextCallIndex,
                                 pending: pendingWrites, failed: failed)
        }
        condition.broadcast()
        condition.unlock()
    }

    func sealedSnapshot() -> JSON? {
        condition.lock(); let snapshot = frozen; condition.unlock()
        guard let snapshot else { return nil }
        // Serialization/sorting is deliberately outside the coordination lock.
        let records: [JSON] = snapshot.entries.sorted { $0.eventIndex < $1.eventIndex }.map {
            ["event_index": $0.eventIndex, "blob": $0.name, "sha256": $0.sha256, "byte_count": $0.byteCount]
        }
        return ["schema": "private-native-boundary-index.v1", "sequence": sequence,
                "records": records, "reserved_events": snapshot.events, "call_count": snapshot.calls,
                "pending_at_seal": snapshot.pending, "failed": snapshot.failed,
                "complete": !snapshot.failed && snapshot.pending == 0 && records.count == snapshot.events,
                "sealed": true, "synthetic": synthetic, "acceptance_eligible": false]
    }

    func sealedSnapshotData() throws -> Data {
        guard let snapshot = sealedSnapshot() else { throw HarnessError.receipt }
        return try JSONSerialization.data(withJSONObject: snapshot, options: [.sortedKeys])
    }

    private func ensurePrivateRoot() throws {
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700])
        } catch let error as CocoaError where error.code == .fileWriteFileExists { }
        var info = stat()
        guard lstat(root.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { throw HarnessError.unsafeRequest }
    }

    func readAcceptedRecords() throws -> [JSON] {
        guard let snapshot = sealedSnapshot(), let entries = snapshot["records"] as? [JSON] else {
            throw HarnessError.receipt
        }
        return try entries.map { entry in
            guard let index = entry["event_index"] as? Int,
                  let name = entry["blob"] as? String,
                  name == ".session-\(sequence)-native-boundary-\(index).blob",
                  let expectedSHA = entry["sha256"] as? String,
                  let expectedSize = entry["byte_count"] as? Int else { throw HarnessError.receipt }
            let bytes = try readPrivate(root.appendingPathComponent(name).path)
            guard bytes.count == expectedSize,
                  SHA256.hash(data: bytes).map({ String(format: "%02x", $0) }).joined() == expectedSHA,
                  let record = try JSONSerialization.jsonObject(with: bytes) as? JSON,
                  record["event_index"] as? Int == index else { throw HarnessError.receipt }
            return record
        }
    }

    // Auxiliary diagnostic persistence occurs only after the session lifecycle
    // has finished. It is never on ownership, key release, quit, finish or seal.
    func writeSealedIndex() throws {
        guard let snapshot = sealedSnapshot() else { throw HarnessError.receipt }
        try ensurePrivateRoot()
        try writeExclusive(snapshot, root.appendingPathComponent("session-\(sequence)-native-boundary-index.json").path)
    }
}

struct PrivateNativeCallBoundary {
    let diagnostics: PrivateStageDiagnostics
    let callIndex: Int
    let stage: PrivateNativeStage
    func isActive() -> Bool { diagnostics.isActive() }
    func record(_ phase: PrivateNativePhase) throws {
        try diagnostics.record(stage: stage, phase: phase, callIndex: callIndex)
    }
    func recordBestEffort(_ phase: PrivateNativePhase) {
        try? record(phase)
    }
    func waitUntilFlushed(deadline: UInt64) -> Bool { diagnostics.waitUntilFlushed(deadline: deadline) }
    func waitUntilFlushedAsync(deadline: UInt64) async -> Bool {
        await diagnostics.waitUntilFlushedAsync(deadline: deadline)
    }
}

// SDK references are opaque outside a timed framework operation. All metadata
// used by the lifecycle, including key release, is copied inside that envelope.
struct RetainedNativeWindow {
    let object: SCWindow
    let windowID: CGWindowID
    let ownerPID: pid_t
    let isOnScreen: Bool
    let width: Int
    let height: Int
}

struct NativeChildAdapters {
    private static let diagnosticQueue = DispatchQueue(label: "org.genewhip.private-native-start", qos: .userInitiated)
    static func enqueueNativeStart(_ operation: @escaping () -> Void) {
        diagnosticQueue.async(execute: operation)
    }

    static func nativeCallBoundary(_ diagnostics: PrivateStageDiagnostics?, operation: PrivateNativeStage) throws -> PrivateNativeCallBoundary? {
        guard let diagnostics else { return nil }
        return try diagnostics.beginCall(operation)
    }

    static func ownsWithTrace(_ child: OwnedChild, diagnostics: PrivateStageDiagnostics?) -> Bool {
        ownsWithTrace(diagnostics: diagnostics) { child.stillOwnsProcess() }
    }

    static func ownsWithTrace(diagnostics: PrivateStageDiagnostics?, identity: () -> Bool) -> Bool {
        guard let diagnostics else { return identity() }
        do { try diagnostics.record(stage: .ownershipValidation, phase: .entered) }
        catch { return false }
        let owned = identity()
        do { try diagnostics.record(stage: .ownershipValidation, phase: .returned) }
        catch { return false }
        return owned
    }

    static func ownsForCleanup(_ identity: () -> Bool) -> Bool { identity() }

    static func withTraceBarrier<Value>(diagnostics: PrivateStageDiagnostics?, deadline: UInt64,
        identity: () -> Bool, operation: () throws -> Value) async throws -> Value {
        if let diagnostics, !((await diagnostics.waitUntilFlushedAsync(deadline: deadline))) {
            throw DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt
        }
        guard ownsForCleanup(identity), DispatchTime.now().uptimeNanoseconds < deadline,
              diagnostics?.isActive() ?? true else { throw HarnessError.processIdentity }
        return try operation()
    }

    private struct DarwinProcessStatus: ProcessStatusBoundary {
        func snapshot(executablePath: String, currentUID: uid_t, deadlineNanos: UInt64) -> ProcessStatusSnapshot {
            return NativeChildAdapters.currentUIDExecutableSnapshot(path: executablePath, deadline: deadlineNanos)
        }
    }

    static func permissionPreflight() -> (postEvents: Bool, screenCapture: Bool) {
        NativeSessionCallSpy.record()
        // Nonprompting checks only. Requests are intentionally never issued here.
        return (CGPreflightPostEventAccess(), CGPreflightScreenCaptureAccess())
    }

    static func existingPinnedAppInstances(_ appURL: URL) -> ExecutableAdmission {
        return exactPinnedAppAdmission(appURL).status
    }

    static func exactPinnedAppAdmission(_ appURL: URL) -> AdmissionQueryResult {
        NativeSessionCallSpy.record()
        let deadline = DispatchTime.now().uptimeNanoseconds &+ 5_000_000_000
        return CurrentExecutableAdmission.queryDetailed(DarwinProcessStatus(), executablePath: appURL.path,
                                                        currentUID: getuid(), deadlineNanos: deadline)
    }

    static func ownedChildIsSoleMatch(_ child: OwnedChild, executablePath: String) -> Bool {
        NativeSessionCallSpy.record()
        guard child.stillOwnsProcess(), child.uid == getuid(), child.executablePath == executablePath else { return false }
        let deadline = DispatchTime.now().uptimeNanoseconds &+ 5_000_000_000
        let expected = ProcessStatusIdentity(pid: child.pid, uid: child.uid, start: child.startToken, path: executablePath)
        return CurrentExecutableAdmission.confirmsSoleOwnedChild(DarwinProcessStatus(), expected: expected,
                                                                 deadlineNanos: deadline)
    }

    private static func currentUIDExecutableSnapshot(path: String, deadline: UInt64) -> ProcessStatusSnapshot {
        func incomplete(_ reason: AdmissionQueryReason) -> ProcessStatusSnapshot {
            ProcessStatusSnapshot(complete: false, candidates: [], failureReason: reason)
        }
        // Ask libproc for only this UID. Enumerating all users can fail closed on
        // unrelated protected processes and cannot establish this user's app state.
        let currentUID = getuid()
        struct DarwinUIDProcessList: UIDProcessListBoundary {
            let uid: uid_t
            func requiredBytes() -> Int32 {
                proc_listpids(UInt32(PROC_UID_ONLY), UInt32(uid), nil, 0)
            }
            func fill(_ buffer: UnsafeMutableBufferPointer<pid_t>) -> Int32 {
                proc_listpids(UInt32(PROC_UID_ONLY), UInt32(uid), buffer.baseAddress,
                              Int32(buffer.count * MemoryLayout<pid_t>.size))
            }
        }
        let pids: [pid_t]
        switch boundedUIDProcessList(DarwinUIDProcessList(uid: currentUID), deadlineNanos: deadline) {
        case .complete(let values): pids = values
        case .incomplete(let reason): return incomplete(reason)
        }
        var found: [ProcessStatusIdentity] = []
        for pid in pids where pid > 0 {
            guard DispatchTime.now().uptimeNanoseconds < deadline else { return incomplete(.deadlineExpired) }
            let info: proc_bsdinfo
            switch admissionProcessBSDInfo(pid, stage: .identityInfo) {
            case .success(let value): info = value
            case .failure(let reason): return incomplete(reason)
            }
            let first = AdmissionProcessMetadata(info)
            guard first.pid == Int32(pid), first.uid == currentUID else { return incomplete(.processIdentityDrift) }
            let pathResult: Result<String, AdmissionQueryReason>?
            if first.status == UInt32(SZOMB) {
                pathResult = nil
            } else {
                guard DispatchTime.now().uptimeNanoseconds < deadline else { return incomplete(.deadlineExpired) }
                pathResult = admissionExecutablePath(pid)
            }
            guard DispatchTime.now().uptimeNanoseconds < deadline else { return incomplete(.deadlineExpired) }
            let afterInfo: proc_bsdinfo
            switch admissionProcessBSDInfo(pid, stage: .identityInfo) {
            case .success(let value): afterInfo = value
            case .failure(let reason): return incomplete(reason)
            }
            let classification = classifyAdmissionProcess(pid: Int32(pid), first: first,
                second: AdmissionProcessMetadata(afterInfo), executablePath: pathResult,
                currentUID: currentUID, targetPath: path)
            switch classification {
            case .candidate(let identity): found.append(identity)
            case .otherExecutable, .confirmedZombie: continue
            case .incomplete(let reason): return incomplete(reason)
            }
            if found.count > 1 { return ProcessStatusSnapshot(complete: true, candidates: found) }
        }
        return ProcessStatusSnapshot(complete: true, candidates: found)
    }

    static func postKey(_ keyCode: CGKeyCode, down: Bool, to pid: pid_t) -> Bool {
        guard let event = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: down) else { return false }
        event.postToPid(pid)
        return true
    }

    static func windows(ownedBy pid: pid_t, deadline: UInt64, root: URL, sequence: Int,
                        diagnostics: PrivateStageDiagnostics?) async throws -> [RetainedNativeWindow] {
        let boundary = try nativeCallBoundary(diagnostics, operation: .shareableContent)
        let callDeadline = min(deadline, DispatchTime.now().uptimeNanoseconds + 10_000_000_000)
        return try await boundedTransformedNativeCall(deadline: callDeadline, boundary: boundary,
            transformStage: .windowSnapshot, start: { complete in
                SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: true) { content, error in
                    if let error { complete(.failure(error)) }
                    else if let content { complete(.success(content)) }
                    else { complete(.failure(HarnessError.receipt)) }
                }
            }, transform: { (content: SCShareableContent) in
                try snapshotNativeWindows(content, ownedBy: pid)
            })
    }

    static func snapshotNativeWindows(_ content: SCShareableContent, ownedBy pid: pid_t) throws -> [RetainedNativeWindow] {
        try content.windows.compactMap { window in
            guard window.isOnScreen, window.owningApplication?.processID == pid else { return nil }
            let frame = window.frame
            guard frame.width.isFinite, frame.height.isFinite,
                  frame.width > 0, frame.height > 0, frame.width <= 16384, frame.height <= 16384 else {
                throw HarnessError.receipt
            }
            return RetainedNativeWindow(object: window, windowID: window.windowID,
                ownerPID: pid, isOnScreen: true, width: max(1, Int(frame.width)), height: max(1, Int(frame.height)))
        }
    }

    static func capture(_ retained: RetainedNativeWindow, deadline: UInt64, root: URL, sequence: Int,
                        diagnostics: PrivateStageDiagnostics?, identity: @escaping () -> Bool) async throws -> CGImage {
        NativeSessionCallSpy.record()
        guard retained.isOnScreen, retained.ownerPID > 0 else { throw HarnessError.receipt }
        let current = try await windows(ownedBy: retained.ownerPID, deadline: deadline, root: root,
                                        sequence: sequence, diagnostics: diagnostics)
        let boundary = try nativeCallBoundary(diagnostics, operation: .screenshotImage)
        let callDeadline = min(deadline, DispatchTime.now().uptimeNanoseconds + 10_000_000_000)
        let image: CGImage = try await boundedPreparedNativeCall(deadline: callDeadline, boundary: boundary,
            preparationStage: .screenshotPreparation, authorize: identity, prepare: {
                // SDK object construction can block too. Keep the whole
                // preparation inside the already armed startup envelope.
                guard current.count == 1, current[0].windowID == retained.windowID,
                      current[0].ownerPID == retained.ownerPID else { throw HarnessError.receipt }
                try diagnostics?.record(stage: .contentFilterInit, phase: .entered)
                let filter = SCContentFilter(desktopIndependentWindow: retained.object)
                try diagnostics?.record(stage: .contentFilterInit, phase: .returned)
                try diagnostics?.record(stage: .streamConfigurationInit, phase: .entered)
                let config = SCStreamConfiguration()
                try diagnostics?.record(stage: .streamConfigurationInit, phase: .returned)
                try diagnostics?.record(stage: .streamWidthSet, phase: .entered)
                config.width = retained.width
                try diagnostics?.record(stage: .streamWidthSet, phase: .returned)
                try diagnostics?.record(stage: .streamHeightSet, phase: .entered)
                config.height = retained.height
                try diagnostics?.record(stage: .streamHeightSet, phase: .returned)
                return (filter, config)
            }, invoke: { prepared, complete in
            diagnostics?.recordBestEffort(stage: .captureImageInvocation, phase: .entered)
            SCScreenshotManager.captureImage(contentFilter: prepared.0, configuration: prepared.1) { image, error in
                diagnostics?.recordBestEffort(stage: .captureCallback, phase: .entered)
                if let error { complete(.failure(error)) }
                else if let image { complete(.success(image)) }
                else { complete(.failure(HarnessError.receipt)) }
                diagnostics?.recordBestEffort(stage: .captureCallback, phase: .returned)
            }
            diagnostics?.recordBestEffort(stage: .captureImageInvocation, phase: .returned)
        })
        return image
    }

    static func png(_ image: CGImage, diagnostics: PrivateStageDiagnostics? = nil) throws -> Data {
        try diagnostics?.record(stage: .pngEncoding, phase: .entered)
        defer { diagnostics?.recordBestEffort(stage: .pngEncoding, phase: .returned) }
        let representation = NSBitmapImageRep(cgImage: image)
        guard let data = representation.representation(using: .png, properties: [:]), !data.isEmpty else {
            throw HarnessError.receipt
        }
        return data
    }

    static func validate(_ window: RetainedNativeWindow, for child: OwnedChild, root: URL, sequence: Int,
                         diagnostics: PrivateStageDiagnostics?) async throws {
        NativeSessionCallSpy.record()
        guard ownsWithTrace(child, diagnostics: diagnostics), window.isOnScreen,
              window.ownerPID == child.pid else { throw HarnessError.processIdentity }
        let current = try await windows(ownedBy: child.pid, deadline: child.workDeadlineNanos,
            root: root, sequence: sequence, diagnostics: diagnostics)
        guard current.count == 1, current[0].windowID == window.windowID,
              current[0].ownerPID == child.pid else { throw HarnessError.receipt }
    }

    static func waitForWindow(_ child: OwnedChild, root: URL, sequence: Int,
                              diagnostics: PrivateStageDiagnostics?) async throws -> RetainedNativeWindow {
        NativeSessionCallSpy.record()
        let end = min(child.workDeadlineNanos, DispatchTime.now().uptimeNanoseconds + 10_000_000_000)
        while DispatchTime.now().uptimeNanoseconds < end {
            guard ownsWithTrace(child, diagnostics: diagnostics), DispatchTime.now().uptimeNanoseconds < end else {
                throw HarnessError.processIdentity
            }
            let found = try await windows(ownedBy: child.pid, deadline: end,
                root: root, sequence: sequence, diagnostics: diagnostics)
            if found.count == 1 { return found[0] }
            let now = DispatchTime.now().uptimeNanoseconds
            guard child.workDeadlineNanos > now else { throw HarnessError.deadline }
            try await Task.sleep(nanoseconds: min(250_000_000, child.workDeadlineNanos - now))
        }
        throw HarnessError.receipt
    }

    static func savePrivate(_ data: Data, to url: URL) throws {
        guard data.count <= 16 * 1024 * 1024 else { throw HarnessError.receipt }
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw HarnessError.receipt }
        var ok = false
        defer { _ = fsync(fd); _ = close(fd); if !ok { _ = unlink(url.path) } }
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { throw HarnessError.receipt }
            var offset = 0
            while offset < data.count {
                let count = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
                guard count > 0 else { throw HarnessError.receipt }
                offset += count
            }
        }
        ok = true
    }

    static func atomicPrivateJSON(_ object: JSON, at url: URL) throws {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard data.count <= 64 * 1024 else { throw HarnessError.receipt }
        let parent = url.deletingLastPathComponent()
        let parentFD = open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parentFD >= 0 else { throw HarnessError.receipt }
        defer { _ = close(parentFD) }
        var info = stat()
        guard fstat(parentFD, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { throw HarnessError.receipt }
        let name = ".\(url.lastPathComponent).\(UUID().uuidString).tmp"
        let tempURL = parent.appendingPathComponent(name)
        try savePrivate(data, to: tempURL)
        guard rename(tempURL.path, url.path) == 0, fsync(parentFD) == 0 else {
            _ = unlink(tempURL.path); throw HarnessError.receipt
        }
    }

    static func consumeClaim(_ url: URL) throws -> Int {
        let lockURL = url.appendingPathExtension("lock")
        let parent = url.deletingLastPathComponent()
        let parentFD = open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parentFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(parentFD) }
        var parentInfo = stat()
        guard fstat(parentFD, &parentInfo) == 0, (parentInfo.st_mode & S_IFMT) == S_IFDIR,
              parentInfo.st_uid == getuid(), (parentInfo.st_mode & 0o777) == 0o700 else {
            throw HarnessError.authorization
        }
        let lockFD = openat(parentFD, lockURL.lastPathComponent, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard lockFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(lockFD); _ = unlinkat(parentFD, lockURL.lastPathComponent, 0) }
        let raw = try readPrivate(url.path)
        let claimURL = url
        let claimInfoFD = openat(parentFD, claimURL.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard claimInfoFD >= 0 else { throw HarnessError.authorization }
        var claimInfo = stat()
        let claimSafe = fstat(claimInfoFD, &claimInfo) == 0 && (claimInfo.st_mode & S_IFMT) == S_IFREG &&
            claimInfo.st_nlink == 1 && claimInfo.st_uid == getuid() && (claimInfo.st_mode & 0o777) == 0o600
        _ = close(claimInfoFD)
        guard claimSafe else { throw HarnessError.authorization }
        guard uniqueFlatKeys(raw), let claim = try JSONSerialization.jsonObject(with: raw) as? JSON,
              Set(claim.keys) == Set(["schema", "reserved", "sessions_used", "max_sessions"]),
              strictJSONInteger(claim["schema"]) == 1,
              let reserved = claim["reserved"] as? NSNumber, CFGetTypeID(reserved) == CFBooleanGetTypeID(), reserved.boolValue,
              let used = strictJSONInteger(claim["sessions_used"]), used >= 0,
              let maximum = strictJSONInteger(claim["max_sessions"]), maximum == 2,
              used < maximum else {
            throw HarnessError.authorization
        }
        try atomicPrivateJSON(["schema": 1, "reserved": true, "sessions_used": used + 1,
                               "max_sessions": maximum], at: url)
        return used + 1
    }

    static func consumeSuccessorClaim(_ url: URL, sequence: Int, batchID: String) throws -> Int {
        let lockName = url.lastPathComponent + ".lock"
        let dirFD = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(dirFD) }
        var dirInfo = stat()
        guard fstat(dirFD, &dirInfo) == 0, dirInfo.st_uid == getuid(), (dirInfo.st_mode & 0o777) == 0o700 else { throw HarnessError.authorization }
        let lockFD = openat(dirFD, lockName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard lockFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(lockFD); _ = unlinkat(dirFD, lockName, 0) }
        let raw = try readPrivate(url.path)
        guard uniqueFlatKeys(raw), let value = try JSONSerialization.jsonObject(with: raw) as? JSON,
              Set(value.keys) == Set(["schema", "batch_id", "sequence", "state", "synthetic"]),
              value["schema"] as? String == "recovery-claim.v1", value["batch_id"] as? String == batchID,
              strictJSONInteger(value["sequence"]) == sequence, value["state"] as? String == "available",
              let synthetic = value["synthetic"] as? NSNumber, CFGetTypeID(synthetic) == CFBooleanGetTypeID(), !synthetic.boolValue else {
            throw HarnessError.authorization
        }
        try atomicPrivateJSON(["schema": "recovery-claim.v1", "batch_id": batchID,
                              "sequence": sequence, "state": "consumed", "synthetic": false], at: url)
        return sequence
    }

    static func consumePrivateRouteClaim(_ url: URL, sequence: Int, batchID: String,
                                         synthetic: Bool = false) throws -> Int {
        let lockName = url.lastPathComponent + ".lock"
        let dirFD = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(dirFD) }
        var dirInfo = stat()
        guard fstat(dirFD, &dirInfo) == 0, dirInfo.st_uid == getuid(), (dirInfo.st_mode & 0o777) == 0o700 else {
            throw HarnessError.authorization
        }
        let lockFD = openat(dirFD, lockName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard lockFD >= 0 else { throw HarnessError.authorization }
        defer { _ = close(lockFD); _ = unlinkat(dirFD, lockName, 0) }
        let raw = try readPrivate(url.path)
        guard uniqueFlatKeys(raw), let claim = try JSONSerialization.jsonObject(with: raw) as? JSON,
              Set(claim.keys) == Set(["schema", "batch_id", "sequence", "state", "synthetic"]),
              claim["schema"] as? String == "private-route-claim.v1", claim["batch_id"] as? String == batchID,
              strictJSONInteger(claim["sequence"]) == sequence, claim["state"] as? String == "available",
              let provenance = claim["synthetic"] as? NSNumber,
              CFGetTypeID(provenance) == CFBooleanGetTypeID(), provenance.boolValue == synthetic else {
            throw HarnessError.authorization
        }
        try atomicPrivateJSON(["schema": "private-route-claim.v1", "batch_id": batchID,
                              "sequence": sequence, "state": "consumed", "synthetic": synthetic], at: url)
        return sequence
    }

    static func claimCount(_ url: URL) throws -> Int {
        let raw = try readPrivate(url.path)
        guard let claim = try JSONSerialization.jsonObject(with: raw) as? JSON,
              Set(claim.keys) == Set(["schema", "reserved", "sessions_used", "max_sessions"]),
              let used = strictJSONInteger(claim["sessions_used"]),
              let maximum = strictJSONInteger(claim["max_sessions"]),
              maximum == 2, used >= 0, used <= 2 else { throw HarnessError.authorization }
        return used
    }

    static func key(_ code: CGKeyCode, down: Bool, child: OwnedChild, window: RetainedNativeWindow,
                    edge: KeyEdge, root: URL, sequence: Int,
                    diagnostics: PrivateStageDiagnostics?,
                    authorizeDown: (() -> UInt64?) -> Bool = { $0() != nil }) async throws -> EventReceipt {
        NativeSessionCallSpy.record()
        try await validate(window, for: child, root: root, sequence: sequence, diagnostics: diagnostics)
        let deadline = down ? child.workDeadlineNanos : child.sessionDeadlineNanos
        guard ownsWithTrace(child, diagnostics: diagnostics), DispatchTime.now().uptimeNanoseconds < deadline else {
            throw HarnessError.deadline
        }
        return try await withTraceBarrier(diagnostics: diagnostics, deadline: deadline,
            identity: { child.stillOwnsProcess() }) {
                var timestamp: UInt64?
                let post: () -> UInt64? = {
                    let value = DispatchTime.now().uptimeNanoseconds
                    guard postKey(code, down: down, to: child.pid) else { return nil }
                    if down { child.noteKeyDown(code, at: value) }
                    timestamp = value
                    return value
                }
                if down {
                    guard authorizeDown(post) else { throw HarnessError.deadline }
                } else {
                    guard post() != nil else { throw HarnessError.receipt }
                }
                guard let timestamp else { throw HarnessError.receipt }
                return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                                    timestampNanos: timestamp, released: !down)
            }
    }

    // Releases use the already-retained window target and verified Process
    // identity. They must remain possible inside the reserved cleanup window,
    // after a capture has exhausted the work deadline; no ScreenCaptureKit
    // await is allowed between a held key and its up edge.
    static func releaseKey(_ code: CGKeyCode, child: OwnedChild, window: RetainedNativeWindow,
                           edge: KeyEdge) throws -> EventReceipt {
        NativeSessionCallSpy.record()
        // This is a safety unwind, never a new down edge. Avoid a whole-bundle
        // hash while holding a key, but still prove exact retained process identity.
        guard child.stillOwnsProcess(validateBindings: false), window.isOnScreen,
              window.ownerPID == child.pid, window.windowID > 0,
              child.keyReleaseDeadline(code) != nil,
              DispatchTime.now().uptimeNanoseconds < child.sessionDeadlineNanos else {
            throw HarnessError.processIdentity
        }
        let timestamp = DispatchTime.now().uptimeNanoseconds
        guard postKey(code, down: false, to: child.pid) else { throw HarnessError.receipt }
        child.noteKeyReleased(code)
        return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                            timestampNanos: timestamp, released: true)
    }

    static func greenMarkerCenter(_ image: CGImage, diagnostics: PrivateStageDiagnostics? = nil) -> Double? {
        diagnostics?.recordBestEffort(stage: .pixelExtraction, phase: .entered)
        defer { diagnostics?.recordBestEffort(stage: .pixelExtraction, phase: .returned) }
        let width = image.width, height = image.height
        guard width > 0, height > 0, width * height <= 8_000_000 else { return nil }
        let bytesPerRow = width * 4
        var pixels = [UInt8](repeating: 0, count: bytesPerRow * height)
        guard let context = CGContext(data: &pixels, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: bytesPerRow, space: CGColorSpaceCreateDeviceRGB(),
                                      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue) else { return nil }
        context.translateBy(x: 0, y: CGFloat(height)); context.scaleBy(x: 1, y: -1)
        context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        // The fixture places its marker on the plane row beginning at y=40
        // of a 224-line picture; include modest crop/scale tolerance while
        // excluding menus, borders, and most emulator chrome.
        let y0 = max(0, height * 12 / 100), y1 = min(height, height * 31 / 100)
        var columns = [Int](repeating: 0, count: width)
        for y in y0..<y1 {
            for x in 0..<width {
                let i = y * bytesPerRow + x * 4
                let r = pixels[i], g = pixels[i + 1], b = pixels[i + 2]
                if g > 150 && r < 90 && b < 90 { columns[x] += 1 }
            }
        }
        let minCluster = max(2, width / 320)
        var bestStart = -1, bestEnd = -1, bestCount = 0, x = 0
        while x < width {
            while x < width && columns[x] == 0 { x += 1 }
            let start = x
            var count = 0
            while x < width && columns[x] > 0 { count += columns[x]; x += 1 }
            if x - start >= minCluster && count > bestCount { bestStart = start; bestEnd = x; bestCount = count }
        }
        guard bestStart >= 0, bestCount >= 8 else { return nil }
        return Double(bestStart + bestEnd - 1) / 2
    }

    static func whiteTitlePixels(_ image: CGImage, diagnostics: PrivateStageDiagnostics? = nil) -> Int {
        diagnostics?.recordBestEffort(stage: .pixelExtraction, phase: .entered)
        defer { diagnostics?.recordBestEffort(stage: .pixelExtraction, phase: .returned) }
        let width = image.width, height = image.height
        guard width > 0, height > 0, width * height <= 8_000_000 else { return 0 }
        let bytesPerRow = width * 4
        var pixels = [UInt8](repeating: 0, count: bytesPerRow * height)
        guard let context = CGContext(data: &pixels, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: bytesPerRow, space: CGColorSpaceCreateDeviceRGB(),
                                      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue) else { return 0 }
        context.translateBy(x: 0, y: CGFloat(height)); context.scaleBy(x: 1, y: -1)
        context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        var count = 0
        for y in 0..<max(1, height / 8) {
            for x in 0..<width {
                let i = y * bytesPerRow + x * 4
                if pixels[i] > 190 && pixels[i + 1] > 190 && pixels[i + 2] > 190 { count += 1 }
            }
        }
        return count
    }
}

struct NativeSessionResult {
    let publicFacts: JSON
    let privateFacts: JSON
    let passed: Bool
}

struct SessionChildFacts {
    let pid: Int32; let uid: uid_t; let startToken: UInt64; let executablePath: String
    let launchedAtNanos: UInt64; let sessionDeadlineNanos: UInt64; let opaque: Any
    let workDeadlineNanos: UInt64?
    let requestSHA256: String?
    let sourceSHA256: String?
    let synthetic: Bool
    let deadlineReportWriter: ((JSON) throws -> Void)?
    init(pid: Int32, uid: uid_t, startToken: UInt64, executablePath: String,
         launchedAtNanos: UInt64, sessionDeadlineNanos: UInt64, opaque: Any,
         workDeadlineNanos: UInt64? = nil, requestSHA256: String? = nil,
         sourceSHA256: String? = nil, synthetic: Bool = false,
         deadlineReportWriter: ((JSON) throws -> Void)? = nil) {
        self.pid = pid; self.uid = uid; self.startToken = startToken; self.executablePath = executablePath
        self.launchedAtNanos = launchedAtNanos; self.sessionDeadlineNanos = sessionDeadlineNanos
        self.opaque = opaque; self.workDeadlineNanos = workDeadlineNanos
        self.requestSHA256 = requestSHA256; self.sourceSHA256 = sourceSHA256
        self.synthetic = synthetic; self.deadlineReportWriter = deadlineReportWriter
    }
}
struct SessionWindowFacts { let id: UInt32; let opaque: Any }
struct SessionFrameFacts {
    let digest: String; let timestampNanos: UInt64; let windowID: UInt32
    let ownerPID: Int32; let ownerStartToken: UInt64; let onScreen: Bool
    let sameRetainedWindow: Bool; let titleWhitePixels: Int; let markerCenter: Double?
}
struct SessionEnvironment {
    let launch: () throws -> (SessionChildFacts, Int)
    let soleOwned: (SessionChildFacts) -> Bool
    let selectWindow: (SessionChildFacts) async throws -> SessionWindowFacts
    let capture: (SessionChildFacts, SessionWindowFacts, String) async throws -> SessionFrameFacts
    let keyDown: (SessionChildFacts, SessionWindowFacts, KeyEdge, (() -> UInt64?) -> Bool) async throws -> EventReceipt
    let keyUp: (SessionChildFacts, SessionWindowFacts, KeyEdge) throws -> EventReceipt
    let delay: (UInt64) async throws -> Void
    let stillOwns: (SessionChildFacts) -> Bool
    let cleanupOwns: (SessionChildFacts) -> Bool
    let quit: (SessionChildFacts) throws -> Void
    let finish: (SessionChildFacts) -> ChildTerminal
    let traceHealthy: () -> Bool
    let now: () -> UInt64
    let configSHA256: String
    let appSHA256: String
    let moduleSHA256: String
    let fixtureSHA256: String
    var cleanupDispatch: ((String, SessionChildFacts?, SessionWindowFacts?) throws -> Void)?

    init(launch: @escaping () throws -> (SessionChildFacts, Int),
         soleOwned: @escaping (SessionChildFacts) -> Bool,
         selectWindow: @escaping (SessionChildFacts) async throws -> SessionWindowFacts,
         capture: @escaping (SessionChildFacts, SessionWindowFacts, String) async throws -> SessionFrameFacts,
         keyDown: @escaping (SessionChildFacts, SessionWindowFacts, KeyEdge, (() -> UInt64?) -> Bool) async throws -> EventReceipt,
         keyUp: @escaping (SessionChildFacts, SessionWindowFacts, KeyEdge) throws -> EventReceipt,
         delay: @escaping (UInt64) async throws -> Void,
         stillOwns: @escaping (SessionChildFacts) -> Bool,
         cleanupOwns: @escaping (SessionChildFacts) -> Bool,
         quit: @escaping (SessionChildFacts) throws -> Void,
         finish: @escaping (SessionChildFacts) -> ChildTerminal,
         traceHealthy: @escaping () -> Bool, now: @escaping () -> UInt64,
         configSHA256: String, appSHA256: String, moduleSHA256: String, fixtureSHA256: String,
         cleanupDispatch: ((String, SessionChildFacts?, SessionWindowFacts?) throws -> Void)? = nil) {
        self.launch = launch; self.soleOwned = soleOwned; self.selectWindow = selectWindow
        self.capture = capture; self.keyDown = keyDown; self.keyUp = keyUp; self.delay = delay
        self.stillOwns = stillOwns; self.cleanupOwns = cleanupOwns; self.quit = quit
        self.finish = finish; self.traceHealthy = traceHealthy; self.now = now
        self.configSHA256 = configSHA256; self.appSHA256 = appSHA256
        self.moduleSHA256 = moduleSHA256; self.fixtureSHA256 = fixtureSHA256
        self.cleanupDispatch = cleanupDispatch
    }
}

struct PrivateOwnedLifecycleAdapters {
    let stillOwns: (SessionChildFacts) -> Bool
    let cleanupOwns: (SessionChildFacts) -> Bool
    let quit: (SessionChildFacts) throws -> Void
    let finish: (SessionChildFacts) -> ChildTerminal
    let traceHealthy: () -> Bool
}

/// Owns the deadline transition on a Foundation thread so SDK or cooperative
/// executor stalls cannot monopolize the decision to begin owned cleanup.
final class OwnedLifecycleDeadlineGuard {
    private let lock = NSCondition()
    private var claimed = false
    private var completed = false
    private var cancelled = false
    private let deadline: UInt64
    private let cleanup: (String) -> ChildTerminal?
    private var worker: Thread?
    private var terminalResult: ChildTerminal?

    init(deadline: UInt64, cleanup: @escaping (String) -> ChildTerminal?) {
        self.deadline = deadline
        self.cleanup = cleanup
    }

    func arm() {
        let thread = Thread { [weak self] in self?.supervise() }
        thread.name = "org.genewhip.owned-lifecycle-deadline"
        worker = thread
        thread.start()
    }

    @discardableResult func cancel() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !claimed else { return false }
        cancelled = true; lock.broadcast(); return true
    }

    @discardableResult func requestCleanup(trigger: String) -> ChildTerminal? {
        lock.lock()
        if claimed {
            while !completed { _ = lock.wait(until: Date(timeIntervalSinceNow: 0.05)) }
            let result = terminalResult
            lock.unlock()
            return result
        }
        guard !cancelled else { lock.unlock(); return nil }
        claimed = true
        lock.unlock()
        let cleanupWorker = Thread { [self] in
            let result = cleanup(trigger)
            lock.lock(); terminalResult = result; completed = true; lock.broadcast(); lock.unlock()
        }
        cleanupWorker.name = "org.genewhip.owned-lifecycle-cleanup"; cleanupWorker.start()
        lock.lock()
        while !completed { _ = lock.wait(until: Date(timeIntervalSinceNow: 0.05)) }
        let result = terminalResult
        lock.unlock(); return result
    }

    private func supervise() {
        while true {
            lock.lock()
            if cancelled || claimed { lock.unlock(); return }
            lock.unlock()
            let now = DispatchTime.now().uptimeNanoseconds
            if now >= deadline { requestCleanup(trigger: "session-deadline"); return }
            Thread.sleep(forTimeInterval: min(0.05, Double(deadline - now) / 1_000_000_000))
        }
    }

    var cleanupCompleted: Bool {
        lock.lock(); defer { lock.unlock() }; return completed
    }
}

final class OwnedKeyReleaseObligations {
    private let lock = NSCondition()
    private enum State { case armed, posting, posted, releaseClaimed, finished, revoked }
    private final class Pending {
        let edge: KeyEdge
        let window: SessionWindowFacts
        let workDeadline: UInt64
        let expectedPID: Int32
        let expectedStartToken: UInt64
        let intendedHold: UInt64
        let sessionDeadline: UInt64
        var due: UInt64?
        var scheduledRelease: UInt64?
        var state = State.armed
        var releaseRequested = false
        var receipt: EventReceipt?
        let release: () throws -> EventReceipt
        init(edge: KeyEdge, window: SessionWindowFacts, workDeadline: UInt64,
             expectedPID: Int32, expectedStartToken: UInt64, intendedHold: UInt64,
             sessionDeadline: UInt64, release: @escaping () throws -> EventReceipt) {
            self.edge = edge; self.window = window; self.workDeadline = workDeadline
            self.expectedPID = expectedPID; self.expectedStartToken = expectedStartToken
            self.intendedHold = intendedHold; self.sessionDeadline = sessionDeadline; self.release = release
        }
    }
    private var pending: [Pending] = []
    private var evidence: [JSON] = []
    private var closed = false
    private var unresolvedPostingObserved = false
    private var frozenEvidence: [JSON]?

    func arm(_ edge: KeyEdge, window: SessionWindowFacts, workDeadline: UInt64,
             expectedPID: Int32, expectedStartToken: UInt64,
             sessionDeadline: UInt64, intendedHold: UInt64,
             release: @escaping () throws -> EventReceipt) -> Bool {
        lock.lock()
        guard !closed, !pending.contains(where: { $0.edge == edge }),
              intendedHold > 0, intendedHold <= 1_000_000_000 else { lock.unlock(); return false }
        let item = Pending(edge: edge, window: window, workDeadline: workDeadline,
            expectedPID: expectedPID, expectedStartToken: expectedStartToken,
            intendedHold: intendedHold, sessionDeadline: sessionDeadline, release: release)
        pending.append(item)
        lock.unlock()
        // Start the waiter before authorizing down, so a coordinator stalled
        // immediately after the post cannot delay arming the release timer.
        let timer = Thread { [self] in superviseRelease(item) }
        timer.name = "org.genewhip.owned-key-deadline"; timer.start()
        return true
    }

    private func superviseRelease(_ item: Pending) {
        lock.lock()
        while item.state == .armed || item.state == .posting || item.state == .posted {
            let now = DispatchTime.now().uptimeNanoseconds
            if item.state == .posted, let due = item.scheduledRelease, now >= due {
                lock.unlock(); _ = release(item.edge, wait: false); return
            }
            if item.state != .posted && now >= item.workDeadline { lock.unlock(); return }
            _ = lock.wait(until: Date(timeIntervalSinceNow: 0.005))
        }
        lock.unlock()
    }

    func authorizeDown(_ edge: KeyEdge, post: () -> UInt64?) -> Bool {
        lock.lock()
        guard let item = pending.first(where: { $0.edge == edge }),
              !closed, item.state == .armed,
              DispatchTime.now().uptimeNanoseconds < item.workDeadline else {
            lock.unlock(); return false
        }
        item.state = .posting
        lock.unlock()

        // An admitted, unreturned system call cannot be forcibly cancelled.
        // Cleanup retains that uncertainty and unwinds a returned post once.
        let timestamp = post()
        lock.lock()
        guard let timestamp else {
            item.state = .revoked; lock.broadcast(); lock.unlock(); return false
        }
        let (maximumDue, maxOverflow) = timestamp.addingReportingOverflow(1_000_000_000)
        let (intendedDue, intendedOverflow) = timestamp.addingReportingOverflow(item.intendedHold)
        let due = min(min(maxOverflow ? UInt64.max : maximumDue, item.workDeadline), item.sessionDeadline)
        let scheduledRelease = min(intendedOverflow ? due : intendedDue, due)
        item.due = due; item.scheduledRelease = scheduledRelease
        item.state = .posted
        let revoke = closed || item.releaseRequested || maxOverflow || intendedOverflow
        lock.broadcast()
        lock.unlock()
        if revoke {
            _ = release(edge, wait: false)
            return false
        }
        // The prearmed Foundation waiter owns scheduling independently of
        // Swift tasks, the SDK queue and diagnostic publication. Actual
        // receipts, rather than scheduling intent, establish any time bound.
        return true
    }

    func release(_ edge: KeyEdge, wait: Bool = true) -> EventReceipt? {
        lock.lock()
        guard let item = pending.first(where: { $0.edge == edge }) else { lock.unlock(); return nil }
        if item.state == .posting { item.releaseRequested = true; lock.unlock(); return nil }
        let claimed = item.state == .posted
        if claimed {
            item.state = .releaseClaimed
            appendUnknown(item.edge, due: item.due)
        }
        lock.unlock()
        if claimed {
            let worker = Thread { [self] in finishRelease(item, Result { try item.release() }) }
            worker.name = "org.genewhip.owned-key-release"; worker.start()
        }
        lock.lock(); defer { lock.unlock() }
        if wait {
            while item.state == .releaseClaimed,
                  let due = item.due, DispatchTime.now().uptimeNanoseconds < due {
                _ = lock.wait(until: Date(timeIntervalSinceNow: 0.01))
            }
        }
        guard let receipt = item.receipt, receipt.released,
              receipt.targetPID == item.expectedPID, receipt.targetStartToken == item.expectedStartToken else { return nil }
        return receipt
    }

    private func appendUnknown(_ edge: KeyEdge, due: UInt64?) {
        let row: JSON = ["code": edge == .enterDown ? "enter" : "d", "due_ns": due as Any? ?? NSNull(),
            "attempted_ns": NSNull(), "released": NSNull(), "identity_validated": NSNull()]
        let code = edge == .enterDown ? "enter" : "d"
        if let index = evidence.firstIndex(where: { $0["code"] as? String == code }) { evidence[index] = row }
        else { evidence.append(row) }
    }

    private func finishRelease(_ item: Pending, _ result: Result<EventReceipt, Error>) {
        let attemptedAt = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }
        switch result {
        case .success(let receipt):
            item.receipt = receipt
            storeEvidence(item.edge, due: item.due, receipt: receipt,
                identityValidated: receipt.targetPID == item.expectedPID && receipt.targetStartToken == item.expectedStartToken)
        case .failure:
            storeEvidence(item.edge, due: item.due, receipt: nil, attemptedAt: attemptedAt, identityValidated: false)
        }
        item.state = .finished; lock.broadcast()
    }

    private func storeEvidence(_ edge: KeyEdge, due: UInt64?, receipt: EventReceipt?,
                attemptedAt: UInt64? = nil, identityValidated: Bool? = nil) {
        let row: JSON = ["code": edge == .enterDown ? "enter" : "d",
            "due_ns": due as Any? ?? NSNull(),
            "attempted_ns": (receipt?.timestampNanos ?? attemptedAt) as Any? ?? NSNull(),
            "released": receipt?.released ?? false,
            "identity_validated": identityValidated ?? false]
        let code = edge == .enterDown ? "enter" : "d"
        if let index = evidence.firstIndex(where: { $0["code"] as? String == code }) { evidence[index] = row }
        else { evidence.append(row) }
    }

    func releaseEvidence() -> [JSON] {
        lock.lock(); defer { lock.unlock() }
        return frozenEvidence ?? snapshotEvidence()
    }

    private func snapshotEvidence() -> [JSON] {
        var rows = evidence
        for item in pending where item.state == .posting || item.state == .posted || item.state == .releaseClaimed {
            let code = item.edge == .enterDown ? "enter" : "d"
            if !rows.contains(where: { $0["code"] as? String == code }) {
                rows.append(["code": code, "due_ns": item.due as Any? ?? NSNull(),
                    "attempted_ns": NSNull(), "released": NSNull(), "identity_validated": NSNull()])
            }
        }
        return rows
    }

    func claimAll() -> [(KeyEdge, SessionWindowFacts, UInt64)] {
        lock.lock()
        closed = true
        var claimed: [(KeyEdge, SessionWindowFacts, UInt64)] = []
        var releases: [KeyEdge] = []
        for item in pending {
            if item.state == .posting {
                item.releaseRequested = true
                unresolvedPostingObserved = true
                appendUnknown(item.edge, due: nil)
            } else if item.state == .posted, let due = item.due {
                claimed.append((item.edge, item.window, due))
                releases.append(item.edge)
            } else if item.state == .armed {
                item.state = .revoked
            }
        }
        lock.unlock()
        for edge in releases { _ = release(edge, wait: false) }
        return claimed
    }

    // Give finite release adapters a short independent settlement interval.
    // A stuck adapter cannot consume the normal-close reserve. Freeze unknown
    // rows before close, so late returns cannot rewrite accepted chronology.
    func freezeForClose(deadline: UInt64) {
        let now = DispatchTime.now().uptimeNanoseconds
        let end = min(deadline, now + 100_000_000)
        lock.lock(); defer { lock.unlock() }
        while pending.contains(where: { $0.state == .releaseClaimed }),
              DispatchTime.now().uptimeNanoseconds < end {
            _ = lock.wait(until: Date(timeIntervalSinceNow: 0.005))
        }
        if pending.contains(where: { $0.state == .posting || $0.state == .releaseClaimed }) {
            unresolvedPostingObserved = true
        }
        frozenEvidence = snapshotEvidence()
    }

    var hasUnresolvedPosting: Bool {
        lock.lock(); defer { lock.unlock() }
        return unresolvedPostingObserved || pending.contains(where: { $0.state == .posting || $0.state == .releaseClaimed })
    }
}

final class OwnedLifecycleObservations {
    private let lock = NSLock()
    private var started: UInt64?
    private var ownership: Bool?
    private var closeAttempted: UInt64?
    private var closeReturned: Bool?
    private var terminalValue: ChildTerminal?
    private var triggerValue: String?
    func begin(_ value: UInt64) { lock.lock(); if started == nil { started = value }; lock.unlock() }
    func setOwnership(_ value: Bool) { lock.lock(); ownership = value; lock.unlock() }
    func beginClose(_ value: UInt64) { lock.lock(); closeAttempted = value; lock.unlock() }
    func setCloseReturned(_ value: Bool) { lock.lock(); closeReturned = value; lock.unlock() }
    func setTerminal(_ value: ChildTerminal) { lock.lock(); terminalValue = value; lock.unlock() }
    func setTrigger(_ value: String) { lock.lock(); triggerValue = value; lock.unlock() }
    func snapshot() -> (UInt64?, Bool?, UInt64?, Bool?, ChildTerminal?, String?) {
        lock.lock(); defer { lock.unlock() }
        return (started, ownership, closeAttempted, closeReturned, terminalValue, triggerValue)
    }
}

final class MainOperationResult<T> {
    private let lock = NSLock()
    private var stored: Result<T, Error>?
    func set(_ result: Result<T, Error>) { lock.lock(); stored = result; lock.unlock() }
    func get() -> Result<T, Error>? { lock.lock(); defer { lock.unlock() }; return stored }
}

final class MainOperationGate {
    private let lock = NSLock()
    private var cancelled = false
    func cancel() { lock.lock(); cancelled = true; lock.unlock() }
    private var started = false
    func isCancelled() -> Bool { lock.lock(); defer { lock.unlock() }; return cancelled }
    func begin() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled, !started else { return false }
        started = true
        return true
    }
    func permits(deadline: UInt64, validate: () -> Bool) -> Bool {
        guard !isCancelled(), DispatchTime.now().uptimeNanoseconds < deadline, validate() else { return false }
        return !isCancelled() && DispatchTime.now().uptimeNanoseconds < deadline
    }
}

func runMainThreadBounded<T>(deadline: UInt64, validate: @escaping () -> Bool = { true },
                             operation: @escaping () throws -> T) throws -> T {
    if Thread.isMainThread {
        guard DispatchTime.now().uptimeNanoseconds < deadline, validate(),
              DispatchTime.now().uptimeNanoseconds < deadline else { throw HarnessError.deadline }
        return try operation()
    }
    let result = MainOperationResult<T>()
    let completed = DispatchSemaphore(value: 0)
    let gate = MainOperationGate()
    DispatchQueue.main.async {
        if gate.permits(deadline: deadline, validate: validate), gate.begin(),
           gate.permits(deadline: deadline, validate: validate) {
            result.set(Result { try operation() })
        } else {
            result.set(.failure(HarnessError.deadline))
        }
        completed.signal()
    }
    let now = DispatchTime.now().uptimeNanoseconds
    guard deadline > now,
          completed.wait(timeout: .now() + .nanoseconds(Int(min(deadline - now, UInt64(Int.max))))) == .success else {
        gate.cancel()
        throw HarnessError.deadline
    }
    guard let value = result.get() else { throw HarnessError.receipt }
    return try value.get()
}

struct CleanupDispatchHandshake {
    let nonce: String
    let requestSHA256: String
    let sourceSHA256: String
    let controllerPID: Int32
    let controllerSHA256: String
    let enqueuedNanos: UInt64
    let startedNanos: UInt64
    let returnedNanos: UInt64
    let deadlineNanos: UInt64
    let executedOnMainThread: Bool
}

private struct CleanupDispatchObservation {
    let nonce: String
    let requestSHA256: String
    let sourceSHA256: String
    let controllerSHA256: String
    let controllerPID: Int32
    let startedNanos: UInt64
    let executedOnMainThread: Bool
}

func runCleanupDispatchHandshake(requestSHA256: String, sourceSHA256: String,
                                 controllerSHA256: String, nonce: String, workDeadline: UInt64,
                                 validate: @escaping () -> Bool = { true }) throws -> CleanupDispatchHandshake {
    guard requestSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          sourceSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          controllerSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          nonce.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
        throw HarnessError.authorization
    }
    let enqueued = DispatchTime.now().uptimeNanoseconds
    guard enqueued < workDeadline else { throw HarnessError.deadline }
    let deadline = min(workDeadline, enqueued.addingReportingOverflow(2_000_000_000).partialValue)
    let observation = try runMainThreadBounded(deadline: deadline, validate: validate) {
        CleanupDispatchObservation(nonce: nonce, requestSHA256: requestSHA256,
            sourceSHA256: sourceSHA256, controllerSHA256: controllerSHA256, controllerPID: getpid(),
            startedNanos: DispatchTime.now().uptimeNanoseconds, executedOnMainThread: Thread.isMainThread)
    }
    let returned = DispatchTime.now().uptimeNanoseconds
    guard observation.nonce == nonce, observation.requestSHA256 == requestSHA256,
          observation.sourceSHA256 == sourceSHA256, observation.controllerSHA256 == controllerSHA256,
          observation.controllerPID == getpid(), observation.startedNanos >= enqueued,
          observation.startedNanos <= returned, returned <= deadline, observation.executedOnMainThread,
          validate() else { throw HarnessError.deadline }
    return CleanupDispatchHandshake(nonce: nonce, requestSHA256: requestSHA256,
        sourceSHA256: sourceSHA256, controllerPID: observation.controllerPID,
        controllerSHA256: observation.controllerSHA256, enqueuedNanos: enqueued,
        startedNanos: observation.startedNanos, returnedNanos: returned, deadlineNanos: deadline,
        executedOnMainThread: observation.executedOnMainThread)
}

func cleanupDispatchHandshakeJSON(_ proof: CleanupDispatchHandshake) -> JSON {
    ["schema": "phase9-cleanup-dispatch-handshake.v1", "nonce": proof.nonce,
     "request_sha256": proof.requestSHA256, "source_sha256": proof.sourceSHA256,
     "controller_pid": proof.controllerPID, "controller_sha256": proof.controllerSHA256,
     "enqueued_nanos": proof.enqueuedNanos,
     "started_nanos": proof.startedNanos, "returned_nanos": proof.returnedNanos,
     "deadline_nanos": proof.deadlineNanos, "executed_on_main_thread": proof.executedOnMainThread,
     "status": "serviced", "acceptance_eligible": false]
}

func makeCleanupDispatchCallback(root: URL, sequence: Int, requestSHA256: String,
    sourceSHA256: String, controllerSHA256: String,
    diagnostics: PrivateStageDiagnostics?) -> (String, SessionChildFacts?, SessionWindowFacts?) throws -> Void {
    { stage, facts, selected in
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let now = DispatchTime.now().uptimeNanoseconds
        let deadline = facts.map { min($0.workDeadlineNanos ?? $0.sessionDeadlineNanos, $0.sessionDeadlineNanos) }
            ?? now.addingReportingOverflow(2_000_000_000).partialValue
        try diagnostics?.record(stage: .cleanupDispatch, phase: .entered)
        let proof: CleanupDispatchHandshake
        do {
            proof = try runCleanupDispatchHandshake(requestSHA256: requestSHA256,
            sourceSHA256: sourceSHA256, controllerSHA256: controllerSHA256,
            nonce: nonce, workDeadline: deadline, validate: {
                guard DispatchTime.now().uptimeNanoseconds < deadline else { return false }
                guard let facts else { return true }
                guard facts.pid > 0, facts.startToken > 0, facts.uid == getuid(),
                      facts.executablePath.isEmpty == false else { return false }
                if facts.synthetic {
                    return selected.map { $0.id > 0 } ?? true
                }
                let child = facts.opaque as! OwnedChild
                guard child.stillOwnsProcess(validateBindings: false), child.pid == facts.pid,
                      child.uid == getuid(), child.startToken == facts.startToken,
                      processStartIdentity(child.pid) == child.startToken,
                      child.executablePath == facts.executablePath else { return false }
                if let selected {
                    guard let retained = selected.opaque as? RetainedNativeWindow,
                          selected.id == retained.windowID, retained.windowID > 0,
                          retained.isOnScreen, retained.ownerPID == child.pid else { return false }
                }
                return true
            })
        } catch {
            try diagnostics?.record(stage: .cleanupDispatch, phase: .skipped)
            throw error
        }
        var record = cleanupDispatchHandshakeJSON(proof)
        record["stage"] = stage
        if let facts {
            record["child_pid"] = facts.pid
            record["child_start_token"] = facts.startToken
            record["child_uid"] = facts.uid
            record["child_executable"] = facts.executablePath
            record["child_identity_retained"] = true
        } else {
            record["child_pid"] = NSNull(); record["child_start_token"] = NSNull()
            record["child_uid"] = NSNull(); record["child_executable"] = NSNull()
            record["child_identity_retained"] = false
        }
        if let selected, let facts {
            let retainedOwner = (selected.opaque as? RetainedNativeWindow)?.ownerPID ?? facts.pid
            record["window_id"] = Int(selected.id)
            record["window_owner_pid"] = facts.pid
            record["window_on_screen"] = selected.opaque is RetainedNativeWindow
                ? (selected.opaque as! RetainedNativeWindow).isOnScreen : true
            record["same_retained_window"] = selected.id > 0 && facts.pid == retainedOwner
        } else {
            record["window_id"] = NSNull(); record["window_owner_pid"] = NSNull()
            record["window_on_screen"] = false; record["same_retained_window"] = false
        }
        let suffix = "session-\(sequence)-cleanup-dispatch-\(stage)-\(nonce).json"
        try writeExclusive(record, root.appendingPathComponent(suffix).path)
        try diagnostics?.record(stage: .cleanupDispatch, phase: .returned)
    }
}

func offlineQueuedMainOperationExpiryContract() -> Bool {
    guard Thread.isMainThread else { return false }
    final class State {
        private let lock = NSLock()
        private var count = 0
        private var result: String?
        func ran() { lock.lock(); count += 1; lock.unlock() }
        func finish(_ value: String) { lock.lock(); result = value; lock.unlock() }
        func snapshot() -> (Int, String?) { lock.lock(); defer { lock.unlock() }; return (count, result) }
    }
    func drainMainQueue(until deadline: Date, done: DispatchSemaphore) -> Bool {
        while Date() < deadline {
            if done.wait(timeout: .now()) == .success { return true }
            _ = RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.005))
        }
        return done.wait(timeout: .now()) == .success
    }

    let expired = State(); let expiredDone = DispatchSemaphore(value: 0)
    let expiredDeadline = DispatchTime.now().uptimeNanoseconds + 30_000_000
    Thread.detachNewThread {
        do {
            _ = try runMainThreadBounded(deadline: expiredDeadline) { expired.ran(); return true }
            expired.finish("unexpected-success")
        } catch { expired.finish("caller-expired") }
        expiredDone.signal()
    }
    // Keep the main queue unavailable until the caller has crossed its deadline.
    Thread.sleep(forTimeInterval: 0.08)
    guard drainMainQueue(until: Date(timeIntervalSinceNow: 0.2), done: expiredDone),
          expired.snapshot().0 == 0, expired.snapshot().1 == "caller-expired" else { return false }

    let identity = State(); let identityDone = DispatchSemaphore(value: 0)
    let identityLock = NSLock(); var identityValid = true
    let identityDeadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
    Thread.detachNewThread {
        do {
            _ = try runMainThreadBounded(deadline: identityDeadline, validate: {
                identityLock.lock(); defer { identityLock.unlock() }; return identityValid
            }) { identity.ran(); return true }
            identity.finish("unexpected-success")
        } catch { identity.finish("identity-rejected") }
        identityDone.signal()
    }
    Thread.sleep(forTimeInterval: 0.04)
    identityLock.lock(); identityValid = false; identityLock.unlock()
    return drainMainQueue(until: Date(timeIntervalSinceNow: 0.2), done: identityDone) &&
        identity.snapshot().0 == 0 && identity.snapshot().1 == "identity-rejected"
}

func makePrivateOwnedLifecycleAdapters(diagnostics: PrivateStageDiagnostics?,
    identity: @escaping (SessionChildFacts) -> Bool, now: @escaping () -> UInt64,
    cleanupIdentity: ((SessionChildFacts) -> Bool)? = nil,
    normalQuit: @escaping (SessionChildFacts) throws -> Void,
    finishProcess: @escaping (SessionChildFacts) -> ChildTerminal) -> PrivateOwnedLifecycleAdapters {
    let cleanupOwns: (SessionChildFacts) -> Bool = { facts in
        NativeChildAdapters.ownsForCleanup { (cleanupIdentity ?? identity)(facts) }
    }
    return PrivateOwnedLifecycleAdapters(
        stillOwns: { facts in NativeChildAdapters.ownsWithTrace(diagnostics: diagnostics) { identity(facts) } },
        cleanupOwns: cleanupOwns,
        quit: { facts in
            diagnostics?.recordBestEffort(stage: .normalClose, phase: .entered)
            guard cleanupOwns(facts), now() < facts.sessionDeadlineNanos else { throw HarnessError.processIdentity }
            try normalQuit(facts)
            diagnostics?.recordBestEffort(stage: .normalClose, phase: .returned)
        },
        finish: { facts in
            diagnostics?.recordBestEffort(stage: .finish, phase: .entered)
            let terminal = finishProcess(facts)
            diagnostics?.recordBestEffort(stage: .finish, phase: .returned)
            return terminal
        },
        traceHealthy: { diagnostics?.isCompleteAndHealthy() ?? true })
}

enum SessionAdmissionPolicy {
    case legacyGlobalAdmission
    case privateOwnedChild
}

func observeOwnedClose(_ child: SessionChildFacts, environment: SessionEnvironment,
                       observations: OwnedLifecycleObservations) -> ChildTerminal {
    let closeResult = MainOperationResult<(Bool, Bool)>()
    let closeReturned = DispatchSemaphore(value: 0)
    observations.beginClose(environment.now())
    // Even identity validation or AppKit terminate can remain unreturned. They
    // cannot occupy the independent direct-child terminal/deadline observer.
    let closeWorker = Thread {
        let owns = environment.cleanupOwns(child)
        var returned = false
        do {
            if owns && environment.now() < child.sessionDeadlineNanos {
                try environment.quit(child); returned = true
            }
        } catch { }
        closeResult.set(.success((owns, returned))); closeReturned.signal()
    }
    closeWorker.name = "org.genewhip.owned-normal-close"; closeWorker.start()
    let terminal = environment.finish(child)
    observations.setTerminal(terminal)
    if closeReturned.wait(timeout: DispatchTime(uptimeNanoseconds: child.sessionDeadlineNanos)) == .success,
       let result = closeResult.get(), case .success(let (owns, returned)) = result {
        observations.setOwnership(owns); observations.setCloseReturned(returned)
    }
    // Nil ownership/return means unobserved, never successful cancellation.
    // The worker publishes only to its private box after this snapshot returns.
    return terminal
}

func runSharedSession(_ sequence: Int, environment: SessionEnvironment,
                      policy: SessionAdmissionPolicy = .legacyGlobalAdmission) async throws -> NativeSessionResult {
    if case .privateOwnedChild = policy, let dispatch = environment.cleanupDispatch {
        try dispatch("prelaunch", nil, nil)
    }
    let (child, claimNumber) = try environment.launch()
    let lifecycleGuard: OwnedLifecycleDeadlineGuard?
    let keyObligations = OwnedKeyReleaseObligations()
    let lifecycleObservations = OwnedLifecycleObservations()
    if case .privateOwnedChild = policy, let cleanupDeadline = child.workDeadlineNanos {
        lifecycleGuard = OwnedLifecycleDeadlineGuard(deadline: cleanupDeadline) { trigger in
            lifecycleObservations.begin(environment.now())
            lifecycleObservations.setTrigger(trigger)
            // Revoke down authority before any potentially unreturned identity
            // callback; existing key releases revalidate their own identity.
            _ = keyObligations.claimAll()
            keyObligations.freezeForClose(deadline: child.sessionDeadlineNanos)
            return observeOwnedClose(child, environment: environment, observations: lifecycleObservations)
        }
        lifecycleGuard?.arm()
    } else { lifecycleGuard = nil }
    var window: SessionWindowFacts?
    var frames: [SessionFrameFacts] = []
    var events: [EventReceipt] = []
    var failure: String?
    var startRelease: Task<EventReceipt, Error>?
    var dRelease: Task<EventReceipt, Error>?
    func requireTime(_ reserve: UInt64 = 2_000_000_000) throws {
        let now = environment.now()
        guard child.sessionDeadlineNanos > now, child.sessionDeadlineNanos - now > reserve else { throw HarnessError.deadline }
    }
    func requireSoleOwner() throws {
        switch policy {
        case .legacyGlobalAdmission:
            guard environment.soleOwned(child) else { throw HarnessError.processIdentity }
        case .privateOwnedChild:
            guard environment.stillOwns(child) else { throw HarnessError.processIdentity }
            try requireTime()
            if let selected = window, let dispatch = environment.cleanupDispatch {
                try dispatch("runtime", child, selected)
            }
        }
    }
    func recordCapture(_ selected: SessionWindowFacts, _ name: String) async throws {
        if case .privateOwnedChild = policy, environment.cleanupDispatch != nil { try requireSoleOwner() }
        let frame = try await environment.capture(child, selected, name)
        if case .privateOwnedChild = policy {
            try requireTime()
            guard frame.ownerPID == child.pid, frame.ownerStartToken == child.startToken,
                  frame.windowID == selected.id, frame.onScreen, frame.sameRetainedWindow,
                  frame.timestampNanos >= child.launchedAtNanos,
                  frame.timestampNanos <= environment.now(),
                  frames.last.map({ $0.timestampNanos < frame.timestampNanos }) ?? true else {
                throw HarnessError.processIdentity
            }
        }
        frames.append(frame)
    }
    do {
        try requireSoleOwner()
        let selected = try await environment.selectWindow(child); window = selected
        try requireSoleOwner()
        try requireTime(); try await recordCapture(selected, "session-\(sequence)-baseline.png")
        if case .privateOwnedChild = policy {
            guard (frames.last?.titleWhitePixels ?? 0) > 0 else { throw HarnessError.processIdentity }
        }
        try requireTime(2_500_000_000)
        try requireSoleOwner()
        if case .privateOwnedChild = policy {
            guard let workDeadline = child.workDeadlineNanos else { throw HarnessError.deadline }
            try environment.cleanupDispatch?("key-start", child, selected)
            guard keyObligations.arm(.enterDown, window: selected, workDeadline: workDeadline,
                expectedPID: child.pid, expectedStartToken: child.startToken,
                sessionDeadline: child.sessionDeadlineNanos, intendedHold: 200_000_000, release: {
                try environment.keyUp(child, selected, .enterUp)
            }) else { throw HarnessError.deadline }
        }
        let startAuthorization: (() -> UInt64?) -> Bool = { post in
            if case .privateOwnedChild = policy {
                if let dispatch = environment.cleanupDispatch,
                   (try? dispatch("key-start-execution", child, selected)) == nil { return false }
                return keyObligations.authorizeDown(.enterDown, post: post)
            }
            return post() != nil
        }
        let startDown = try await environment.keyDown(child, selected, .enterDown, startAuthorization)
        events.append(startDown)
        startRelease = Task {
            try await environment.delay(200_000_000)
            if case .privateOwnedChild = policy {
                guard let receipt = keyObligations.release(.enterDown) else { throw HarnessError.receipt }
                return receipt
            }
            return try environment.keyUp(child, selected, .enterUp)
        }
        if let startRelease { events.append(try await startRelease.value) }; startRelease = nil
        if case .privateOwnedChild = policy {
            guard events.count == 2, events[1].timestampNanos >= events[0].timestampNanos,
                  events[1].timestampNanos - events[0].timestampNanos <= 1_000_000_000 else {
                throw HarnessError.deadline
            }
        }
        try requireTime(); try requireSoleOwner()
        try await recordCapture(selected, "session-\(sequence)-after-start.png")
        if case .privateOwnedChild = policy {
            let baselineTitlePixels = frames.first?.titleWhitePixels ?? 0
            let afterStartTitlePixels = frames.last?.titleWhitePixels ?? 0
            guard baselineTitlePixels > 0, afterStartTitlePixels * 2 < baselineTitlePixels else {
                throw HarnessError.processIdentity
            }
        }
        try requireTime(2_500_000_000)
        try requireSoleOwner()
        if case .privateOwnedChild = policy {
            guard let workDeadline = child.workDeadlineNanos else { throw HarnessError.deadline }
            try environment.cleanupDispatch?("key-right", child, selected)
            guard keyObligations.arm(.dDown, window: selected, workDeadline: workDeadline,
                expectedPID: child.pid, expectedStartToken: child.startToken,
                sessionDeadline: child.sessionDeadlineNanos, intendedHold: 500_000_000, release: {
                try environment.keyUp(child, selected, .dUp)
            }) else { throw HarnessError.deadline }
        }
        let rightAuthorization: (() -> UInt64?) -> Bool = { post in
            if case .privateOwnedChild = policy {
                if let dispatch = environment.cleanupDispatch,
                   (try? dispatch("key-right-execution", child, selected)) == nil { return false }
                return keyObligations.authorizeDown(.dDown, post: post)
            }
            return post() != nil
        }
        let rightDown = try await environment.keyDown(child, selected, .dDown, rightAuthorization)
        events.append(rightDown)
        dRelease = Task {
            try await environment.delay(500_000_000)
            if case .privateOwnedChild = policy {
                guard let receipt = keyObligations.release(.dDown) else { throw HarnessError.receipt }
                return receipt
            }
            return try environment.keyUp(child, selected, .dUp)
        }
        try requireSoleOwner()
        try await recordCapture(selected, "session-\(sequence)-right-held.png")
        if let dRelease { events.append(try await dRelease.value) }; dRelease = nil
        if case .privateOwnedChild = policy {
            guard events.count == 4, events[3].timestampNanos >= events[2].timestampNanos,
                  events[3].timestampNanos - events[2].timestampNanos <= 1_000_000_000 else {
                throw HarnessError.deadline
            }
        }
        try requireTime(); try requireSoleOwner()
        try await recordCapture(selected, "session-\(sequence)-after-release.png")
        guard environment.stillOwns(child) else { throw HarnessError.processIdentity }
        try requireTime(0)
        if let lifecycleGuard {
            _ = lifecycleGuard.requestCleanup(trigger: "work-complete")
            let observed = lifecycleObservations.snapshot()
            guard observed.3 == true, observed.5 == "work-complete" else { throw HarnessError.deadline }
        } else { try environment.quit(child) }
    } catch {
        failure = "session-incomplete"
        if lifecycleGuard != nil {
            _ = lifecycleGuard?.requestCleanup(trigger: "operation-deadline")
        } else {
            if let startRelease { _ = try? await startRelease.value }
            if let dRelease { _ = try? await dRelease.value }
            if environment.cleanupOwns(child), environment.now() < child.sessionDeadlineNanos {
                try? environment.quit(child)
            }
        }
    }
    let terminal = lifecycleGuard?.cleanupCompleted == true
        ? (lifecycleGuard?.requestCleanup(trigger: "work-complete") ?? environment.finish(child))
        : environment.finish(child)
    if lifecycleGuard != nil { lifecycleObservations.setTerminal(terminal) }
    if !environment.traceHealthy(), failure == nil { failure = "diagnostics-incomplete" }
    let elapsed = environment.now() &- child.launchedAtNanos
    if keyObligations.hasUnresolvedPosting, failure == nil { failure = "key-post-overlapped-cleanup" }
    let before = frames.first?.titleWhitePixels ?? 0
    let after = frames.count == 4 ? frames[1].titleWhitePixels : 0
    let titleRemoved = before > 0 && after * 2 < before
    let markerStart = frames.count == 4 ? frames[1].markerCenter.map { Int(($0 / 1.0 * 40.0).rounded()) } : nil
    let markerEnd = frames.count == 4 ? frames[3].markerCenter.map { Int(($0 / 1.0 * 40.0).rounded()) } : nil
    let edgeLabels = events.map { $0.edge == .enterDown ? "start-down" : $0.edge == .enterUp ? "start-up" : $0.edge == .dDown ? "right-down" : "right-up" }
    let holdsBounded = events.count == 4 && events[1].timestampNanos >= events[0].timestampNanos && events[3].timestampNanos >= events[2].timestampNanos && events[1].timestampNanos - events[0].timestampNanos <= 1_000_000_000 && events[3].timestampNanos - events[2].timestampNanos <= 1_000_000_000
    let timing = frames.count == 4 && events.count == 4 && frames[0].timestampNanos < events[0].timestampNanos && frames[1].timestampNanos > events[1].timestampNanos && frames[2].timestampNanos > events[2].timestampNanos && frames[2].timestampNanos < events[3].timestampNanos && frames[3].timestampNanos > events[3].timestampNanos
    let normal = terminal.terminationReason == "exit" && terminal.terminationStatus == 0 && !terminal.timedOut && terminal.cleanupConfirmed
    let passed = failure == nil && elapsed <= 120_000_000_000 && normal && titleRemoved && markerStart == 0 && markerEnd.map { $0 >= 1 && $0 <= 39 } == true && frames.count == 4 && window != nil && holdsBounded && timing && edgeLabels == ["start-down", "start-up", "right-down", "right-up"]
    let digests = frames.map(\.digest)
    let captureDigest = SHA256.hash(data: Data(digests.joined().utf8)).map { String(format: "%02x", $0) }.joined()
    let auditInput = try JSONSerialization.data(withJSONObject: ["captures": digests,
        "terminal": ["reason": terminal.terminationReason, "status": terminal.terminationStatus as Any? ?? NSNull()],
        "elapsed": elapsed], options: [.sortedKeys])
    let auditDigest = SHA256.hash(data: auditInput).map { String(format: "%02x", $0) }.joined()
    let publicFacts: JSON = ["sequence": sequence, "provenance": "audited-native", "app_sha256": environment.appSHA256, "module_sha256": environment.moduleSHA256, "config_sha256": environment.configSHA256, "fixture_sha256": environment.fixtureSHA256, "duration_ms": Int(elapsed / 1_000_000), "title_removed": titleRemoved, "marker_start": markerStart ?? -1, "marker_end": markerEnd ?? -1, "event_edges": edgeLabels, "released": events.count == 4 && events[1].released && events[3].released, "capture_sha256": captureDigest, "normal_exit_reason": terminal.terminationReason, "normal_exit_status": terminal.terminationStatus as Any? ?? NSNull(), "wait_reaped": terminal.cleanupConfirmed, "same_window_owner": window != nil, "same_window_identity": window != nil, "audit_sha256": auditDigest]
    var privateFacts: JSON = ["pid": child.pid, "uid": child.uid, "start_token": child.startToken,
        "executable": child.executablePath, "window_id": window?.id as Any? ?? NSNull(),
        "capture_sha256": digests, "events": events.map { ["edge": $0.edge.rawValue, "pid": $0.targetPID,
            "start_token": $0.targetStartToken, "timestamp_ns": $0.timestampNanos, "released": $0.released] as JSON },
        "capture_timestamps_ns": frames.map(\.timestampNanos), "session_start_ns": child.launchedAtNanos,
        "capture_window_ids": frames.map(\.windowID), "capture_receipts": frames.map {
            ["owner_pid": $0.ownerPID, "owner_start_token": $0.ownerStartToken, "window_id": $0.windowID,
             "on_screen": $0.onScreen, "same_retained_window": $0.sameRetainedWindow, "fresh": true] as JSON },
        "elapsed_ns": elapsed, "failure": failure as Any? ?? NSNull(),
        "termination_reason": terminal.terminationReason, "termination_status": terminal.terminationStatus as Any? ?? NSNull(),
        "cleanup_confirmed": terminal.cleanupConfirmed, "claim_number": claimNumber]
    if lifecycleGuard != nil, let requestSHA = child.requestSHA256,
       let sourceSHA = child.sourceSHA256, let reportWriter = child.deadlineReportWriter {
        let observed = lifecycleObservations.snapshot()
        let report: JSON = ["schema": "private-owned-lifecycle-deadline.v1", "sequence": sequence,
            "request_sha256": requestSHA, "source_sha256": sourceSHA, "pid": child.pid,
            "uid": child.uid, "start_token": child.startToken,
            "executable_sha256": SHA256.hash(data: Data(child.executablePath.utf8)).map { String(format: "%02x", $0) }.joined(),
            "window_id": window?.id as Any? ?? NSNull(), "launched_at_ns": child.launchedAtNanos,
            "work_deadline_ns": child.workDeadlineNanos as Any? ?? NSNull(),
            "session_deadline_ns": child.sessionDeadlineNanos, "trigger": observed.5 ?? "operation-deadline",
            "cleanup_started_ns": observed.0 as Any? ?? NSNull(),
            "release_edges": keyObligations.releaseEvidence(),
            "normal_close": ["attempted_ns": observed.2 as Any? ?? NSNull(),
                "returned": observed.3 as Any? ?? NSNull(), "identity_validated": observed.1 as Any? ?? NSNull()],
            "terminal": ["observed_ns": environment.now(),
                "reason": terminal.terminationReason, "status": terminal.terminationStatus as Any? ?? NSNull(),
                "wait_reaped": terminal.cleanupConfirmed, "cleanup_confirmed": terminal.cleanupConfirmed],
            "trace_index_sha256": NSNull(), "synthetic": child.synthetic, "acceptance_eligible": false]
        do { try reportWriter(report); privateFacts["deadline_disposition"] = report }
        catch { failure = "diagnostics-incomplete"; privateFacts["failure"] = failure; privateFacts["deadline_disposition"] = report }
    }
    return NativeSessionResult(publicFacts: publicFacts, privateFacts: privateFacts, passed: passed && failure == nil)
}

/// The single serialized successor session envelope used by native execution and offline fakes.
func recoverySessionReceipt(batchID: String, sequence: Int, request: JSON,
                            publicSessions: [JSON], privateSessions: [JSON],
                            outcome: String, blocker: Any, synthetic: Bool,
                            stageFailure: Any = NSNull(), activityKnown: Bool = true) -> JSON {
    let expected = request["expected"] as? JSON ?? [:]
    let activity: JSON = ["launches": activityKnown ? (publicSessions.isEmpty ? 0 : 1) as Any : NSNull(),
                          "key_events": activityKnown ? privateSessions.reduce(0) { $0 + (($1["events"] as? [JSON])?.count ?? 0) } as Any : NSNull(),
                          "captures": activityKnown ? privateSessions.reduce(0) { $0 + (($1["capture_sha256"] as? [String])?.count ?? 0) } as Any : NSNull()]
    return ["schema": "recovery-native-session.v1", "outcome": outcome, "blocker": blocker,
            "sessions": publicSessions, "private_sessions": privateSessions,
            "acceptance_eligible": false, "synthetic": synthetic,
            "native_activity": activity, "stage_failure": stageFailure,
            "batch_id": batchID, "sequence": sequence,
            "decision_sha256": request["decision_sha256"] ?? NSNull(),
            "source_sha256": request["source_sha256"] ?? NSNull(),
            "review_sha256": request["review_sha256"] ?? NSNull(),
            "readiness_sha256": request["readiness_sha256"] ?? NSNull(), "expected": expected]
}

func admissionQueryReceipt(request: JSON, result: AdmissionQueryResult) -> JSON {
    return ["schema": "genewhip-phase9-admission-query.v1", "query_id": request["query_id"] ?? NSNull(),
        "app_sha256": request["app_sha256"] ?? NSNull(), "source_sha256": request["source_sha256"] ?? NSNull(),
        "review_sha256": request["review_sha256"] ?? NSNull(), "readiness_sha256": request["readiness_sha256"] ?? NSNull(),
        "authority_sha256": request["authority_sha256"] ?? NSNull(), "status": result.status.rawValue,
        "reason": result.reason.rawValue,
        "failure_stage": result.status == .absent ? "none" : "current-app-admission",
        "native_activity": ["process_status_queries": 1, "permission_queries": 0, "launches": 0,
                            "key_events": 0, "captures": 0, "termination_attempts": 0],
        "synthetic": false]
}

func persistAdmissionOnlyQuery(request: JSON, query: () -> AdmissionQueryResult,
                               write: (JSON) throws -> Void) throws {
    try write(admissionQueryReceipt(request: request, result: query()))
}

@available(macOS 13.0, *)
func nativeAdmissionOnly(requestPath: String, receiptPath: String) -> Int32 {
    do {
        let requestRaw = try readPrivate(requestPath)
        guard let request = try JSONSerialization.jsonObject(with: requestRaw) as? JSON,
              Set(request.keys) == Set(["schema", "query_id", "private_root", "app", "app_sha256", "source_sha256",
                                        "review_sha256", "readiness_sha256", "authority_sha256"]),
              request["schema"] as? String == "phase9-admission-query-request.v1",
              let queryID = request["query_id"] as? String,
              queryID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
              let rootPath = request["private_root"] as? String,
              let appPath = request["app"] as? String,
              request["app_sha256"] as? String == NativeChildController.pinnedApp,
              let sourceSHA = request["source_sha256"] as? String,
              sourceSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let reviewSHA = request["review_sha256"] as? String,
              reviewSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let readinessSHA = request["readiness_sha256"] as? String,
              readinessSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let authoritySHA = request["authority_sha256"] as? String,
              authoritySHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw HarnessError.unsafeRequest
        }
        let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
        let temp = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true).standardizedFileURL
        let expectedRoot = temp.appendingPathComponent("genewhip-phase9-admission-\(queryID)", isDirectory: true)
        let requestURL = URL(fileURLWithPath: requestPath).standardizedFileURL
        let receiptURL = URL(fileURLWithPath: receiptPath).standardizedFileURL
        let appURL = URL(fileURLWithPath: appPath).standardizedFileURL
        var rootInfo = stat()
        guard root == expectedRoot, lstat(root.path, &rootInfo) == 0,
              (rootInfo.st_mode & S_IFMT) == S_IFDIR, rootInfo.st_uid == getuid(),
              (rootInfo.st_mode & 0o777) == 0o700,
              requestURL == root.appendingPathComponent("request.json"),
              receiptURL == root.appendingPathComponent("admission-result.json"),
              appURL.path == "/Applications/RetroArch.app/Contents/MacOS/RetroArch" else {
            throw HarnessError.unsafeRequest
        }
        let result = NativeChildAdapters.exactPinnedAppAdmission(appURL)
        try writeExclusive(admissionQueryReceipt(request: request, result: result), receiptPath)
        return 0
    } catch {
        fputs("admission-query: failed-before-finite-result\n", stderr)
        return 1
    }
}

struct NativeCaptureResult {
    let image: CGImage
    let digest: String
    let timestampNanos: UInt64
    let windowID: UInt32
    let ownerPID: Int32
    let ownerStartToken: UInt64
    let onScreen: Bool
    let sameRetainedWindow: Bool
}

struct SessionSequenceOutcome<Value> {
    let values: [Value]
    let failedSequence: Int?
    let failure: Error?
}

func runSessionSequence<Value>(sequences: ClosedRange<Int>,
                               run: (Int) async throws -> Value,
                               shouldContinue: (Value) -> Bool) async -> SessionSequenceOutcome<Value> {
    var values: [Value] = []
    for sequence in sequences {
        do {
            let value = try await run(sequence)
            values.append(value)
            if !shouldContinue(value) { break }
        } catch {
            return SessionSequenceOutcome(values: values, failedSequence: sequence, failure: error)
        }
    }
    return SessionSequenceOutcome(values: values, failedSequence: nil, failure: nil)
}

final class FakeProcessStatus: ProcessStatusBoundary {
    let values: [ProcessStatusSnapshot]
    var calls = 0
    init(values: [ProcessStatusSnapshot]) { self.values = values }
    func snapshot(executablePath: String, currentUID: uid_t, deadlineNanos: UInt64) -> ProcessStatusSnapshot {
        defer { calls += 1 }
        return values[min(calls, values.count - 1)]
    }
}

final class FakeUIDProcessList: UIDProcessListBoundary {
    let requiredValues: [Int32]
    let filledValues: [Int32]
    let returnedPIDs: [[pid_t]]
    var requiredCalls = 0
    var fillCalls = 0
    var capacities: [Int] = []
    init(required: [Int32], filled: [Int32], pids: [[pid_t]] = []) {
        requiredValues = required; filledValues = filled; returnedPIDs = pids
    }
    func requiredBytes() -> Int32 {
        defer { requiredCalls += 1 }
        return requiredValues[min(requiredCalls, requiredValues.count - 1)]
    }
    func fill(_ buffer: UnsafeMutableBufferPointer<pid_t>) -> Int32 {
        defer { fillCalls += 1 }
        let capacity = buffer.count * MemoryLayout<pid_t>.size
        capacities.append(capacity)
        let values = returnedPIDs.isEmpty ? [] : returnedPIDs[min(fillCalls, returnedPIDs.count - 1)]
        for (index, value) in values.prefix(buffer.count).enumerated() { buffer[index] = value }
        return filledValues[min(fillCalls, filledValues.count - 1)]
    }
}

func runAdmittedSession<Value>(sequence: Int, admission: () -> ExecutableAdmission,
                              run: (Int) async throws -> Value) async throws -> Value {
    guard (1...2).contains(sequence), admission() == .absent else { throw HarnessError.processIdentity }
    return try await run(sequence)
}

func priorSessionAuditAllows(sequence: Int, auditValid: Bool) -> Bool {
    sequence == 1 || (sequence == 2 && auditValid)
}

func runAuditedAdmittedSession<Value>(sequence: Int, priorAuditValid: Bool,
                                      admission: () -> ExecutableAdmission,
                                      run: (Int) async throws -> Value) async throws -> Value {
    guard priorSessionAuditAllows(sequence: sequence, auditValid: priorAuditValid) else {
        throw HarnessError.authorization
    }
    return try await runAdmittedSession(sequence: sequence, admission: admission, run: run)
}

func runAuditedPrivateOwnedSession<Value>(sequence: Int, priorAuditValid: Bool,
                                          run: (Int) async throws -> Value) async throws -> Value {
    guard priorSessionAuditAllows(sequence: sequence, auditValid: priorAuditValid) else {
        throw HarnessError.authorization
    }
    return try await run(sequence)
}

func validatePrivateRouteReservation(root: URL, owner: String, token: String,
                                     expectedSHA256: String) -> Bool {
    let path = root.appendingPathComponent("route-reservation.json")
    guard let raw = try? readPrivate(path.path), uniqueFlatKeys(raw),
          SHA256.hash(data: raw).map({ String(format: "%02x", $0) }).joined() == expectedSHA256,
          let value = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          Set(value.keys) == Set(["schema", "owner", "token", "state"]),
          value["schema"] as? String == "genewhip-private-route-reservation.v1",
          value["owner"] as? String == owner, value["token"] as? String == token,
          value["state"] as? String == "held" else { return false }
    return true
}

func offlineAdmissionContract(rootPath: String) async -> Bool {
    let uid = getuid()
    let identity = ProcessStatusIdentity(pid: 77, uid: uid, start: 123, path: "/Applications/RetroArch.app/Contents/MacOS/RetroArch")
    let absent = ProcessStatusSnapshot(complete: true, candidates: [])
    let present = ProcessStatusSnapshot(complete: true, candidates: [identity])
    let multiple = ProcessStatusSnapshot(complete: true, candidates: [identity, identity])
    let incomplete = ProcessStatusSnapshot(complete: false, candidates: [])
    let raced = FakeProcessStatus(values: [absent, present])
    let queryRace = CurrentExecutableAdmission.query(raced, executablePath: identity.path, currentUID: uid,
                                                     deadlineNanos: DispatchTime.now().uptimeNanoseconds + 1_000_000_000)
    let changedIdentities: [ProcessStatusIdentity] = [
        ProcessStatusIdentity(pid: 78, uid: uid, start: 123, path: identity.path),
        ProcessStatusIdentity(pid: 77, uid: uid + 1, start: 123, path: identity.path),
        ProcessStatusIdentity(pid: 77, uid: uid, start: 124, path: identity.path),
        ProcessStatusIdentity(pid: 77, uid: uid, start: 123, path: identity.path + ".renamed")
    ]
    let identityDriftRejected = changedIdentities.allSatisfy { changed in
        CurrentExecutableAdmission.query(FakeProcessStatus(values: [
            ProcessStatusSnapshot(complete: true, candidates: [identity]),
            ProcessStatusSnapshot(complete: true, candidates: [changed])]),
            executablePath: identity.path, currentUID: uid, deadlineNanos: UInt64.max) == .incomplete
    }
    let truncated = CurrentExecutableAdmission.query(FakeProcessStatus(values: [
        ProcessStatusSnapshot(complete: false, candidates: []), absent]), executablePath: identity.path,
        currentUID: uid, deadlineNanos: UInt64.max)
    let exactOwned = CurrentExecutableAdmission.confirmsSoleOwnedChild(FakeProcessStatus(values: [present, present]),
        expected: identity, deadlineNanos: UInt64.max)
    let competingOwned = CurrentExecutableAdmission.confirmsSoleOwnedChild(FakeProcessStatus(values: [multiple, multiple]),
        expected: identity, deadlineNanos: UInt64.max)
    let driftedOwned = CurrentExecutableAdmission.confirmsSoleOwnedChild(FakeProcessStatus(values: [present,
        ProcessStatusSnapshot(complete: true, candidates: [changedIdentities[0]])]), expected: identity,
        deadlineNanos: UInt64.max)
    let queryOutcomes: [ExecutableAdmission] = [CurrentExecutableAdmission.query(FakeProcessStatus(values: [absent, absent]), executablePath: identity.path, currentUID: uid, deadlineNanos: UInt64.max),
                         CurrentExecutableAdmission.query(FakeProcessStatus(values: [present, present]), executablePath: identity.path, currentUID: uid, deadlineNanos: UInt64.max),
                         CurrentExecutableAdmission.query(FakeProcessStatus(values: [multiple, multiple]), executablePath: identity.path, currentUID: uid, deadlineNanos: UInt64.max),
                         CurrentExecutableAdmission.query(FakeProcessStatus(values: [incomplete, incomplete]), executablePath: identity.path, currentUID: uid, deadlineNanos: UInt64.max)]
    var launches: [Int] = []
    do {
        _ = try await runAdmittedSession(sequence: 1, admission: { .present }, run: { value in launches.append(value); return value })
        return false
    } catch { }
    do {
        _ = try await runAdmittedSession(sequence: 1, admission: { .incomplete }, run: { value in launches.append(value); return value })
        return false
    } catch { }
    do {
        let value = try await runAdmittedSession(sequence: 1, admission: { .absent }, run: { value in launches.append(value); return value })
        try writeExclusive(["schema": "recovery-offline-session.v1", "sequence": value,
                            "synthetic": true, "acceptance_eligible": false],
                           URL(fileURLWithPath: rootPath).appendingPathComponent("session-1.json").path)
    } catch { return false }
    let admitted = queryOutcomes == [.absent, .present, .ambiguous, .incomplete] && queryRace == .incomplete &&
        launches == [1] && identityDriftRejected && truncated == .incomplete && exactOwned && !competingOwned && !driftedOwned
    if admitted { print("PASS exact-executable-admission absent=complete-only present=fail-closed ambiguous=fail-closed incomplete=fail-closed race=fail-closed identity-drift=incomplete truncated=incomplete sole-owned=exact-only session-sequence=fail-closed-before-launch native_calls=0") }
    return admitted
}

func offlineAdmissionQueryContract() -> Bool {
    let uid = getuid()
    let path = "/Applications/RetroArch.app/Contents/MacOS/RetroArch"
    let identity = ProcessStatusIdentity(pid: 77, uid: uid, start: 123, path: path)
    let cases: [(ProcessStatusSnapshot, ProcessStatusSnapshot, ExecutableAdmission, AdmissionQueryReason)] = [
        (ProcessStatusSnapshot(complete: true, candidates: []), ProcessStatusSnapshot(complete: true, candidates: []), .absent, .completeStableEmptySnapshot),
        (ProcessStatusSnapshot(complete: true, candidates: [identity]), ProcessStatusSnapshot(complete: true, candidates: [identity]), .present, .exactExecutableVisible),
        (ProcessStatusSnapshot(complete: true, candidates: [identity, identity]), ProcessStatusSnapshot(complete: true, candidates: [identity, identity]), .ambiguous, .multipleExactExecutablesVisible),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processListUnavailable), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processListUnavailable),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processListCapExceeded), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processListCapExceeded),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processListInvalidLength), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processListInvalidLength),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processListTruncatedOrGrown), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processListTruncatedOrGrown),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processMetadataUnavailable), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processMetadataUnavailable),
        (ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processIdentityDrift), ProcessStatusSnapshot(complete: true, candidates: []), .incomplete, .processIdentityDrift),
        (ProcessStatusSnapshot(complete: true, candidates: []), ProcessStatusSnapshot(complete: true, candidates: [identity]), .incomplete, .snapshotDrift)
    ]
    for (first, second, status, reason) in cases {
        let retriesMetadata = !first.complete &&
            (first.failureReason == .processMetadataUnavailable || first.failureReason == .processIdentityDrift)
        let boundary = FakeProcessStatus(values: retriesMetadata ? [first, first, second, second] : [first, second])
        let result = CurrentExecutableAdmission.queryDetailed(boundary, executablePath: path, currentUID: uid,
            deadlineNanos: DispatchTime.now().uptimeNanoseconds + 1_000_000_000)
        guard result.status == status, result.reason == reason else {
            print("FAIL admission-case status=\(result.status.rawValue) reason=\(result.reason.rawValue) expected=\(status.rawValue):\(reason.rawValue)")
            return false
        }
    }
    let transientMetadataFailure = FakeProcessStatus(values: [
        ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processMetadataUnavailable),
        ProcessStatusSnapshot(complete: true, candidates: []),
        ProcessStatusSnapshot(complete: true, candidates: [])
    ])
    let transientResult = CurrentExecutableAdmission.queryDetailed(transientMetadataFailure, executablePath: path,
        currentUID: uid, deadlineNanos: DispatchTime.now().uptimeNanoseconds + 1_000_000_000)
    guard transientResult == AdmissionQueryResult(status: .absent, reason: .completeStableEmptySnapshot),
          transientMetadataFailure.calls == 3 else { print("FAIL metadata-transient calls=\(transientMetadataFailure.calls) status=\(transientResult.status.rawValue):\(transientResult.reason.rawValue)"); return false }
    let persistentMetadataFailure = FakeProcessStatus(values: [
        ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processMetadataUnavailable),
        ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processMetadataUnavailable)
    ])
    let persistentResult = CurrentExecutableAdmission.queryDetailed(persistentMetadataFailure, executablePath: path,
        currentUID: uid, deadlineNanos: DispatchTime.now().uptimeNanoseconds + 1_000_000_000)
    guard persistentResult == AdmissionQueryResult(status: .incomplete, reason: .processMetadataUnavailable),
          persistentMetadataFailure.calls == 2 else { print("FAIL metadata-persistent calls=\(persistentMetadataFailure.calls) status=\(persistentResult.status.rawValue):\(persistentResult.reason.rawValue)"); return false }
    let metadataReasonCases: [(AdmissionMetadataStage, Int32, Bool, AdmissionQueryReason)] = [
        (.uidInfo, ENOENT, false, .processUIDInfoNotFound), (.uidInfo, EACCES, false, .processUIDInfoDenied),
        (.uidInfo, EIO, false, .processUIDInfoOther), (.uidInfo, 0, true, .processUIDInfoUnexpectedSize),
        (.startInfo, ENOENT, false, .processStartInfoNotFound), (.startInfo, EPERM, false, .processStartInfoDenied),
        (.startInfo, EIO, false, .processStartInfoOther), (.startInfo, 0, true, .processStartInfoUnexpectedSize),
        (.executablePath, ENOENT, false, .processPathNotFound), (.executablePath, EACCES, false, .processPathDenied),
        (.executablePath, EIO, false, .processPathOther), (.executablePath, 0, true, .processPathUnexpectedSize)
    ]
    for (stage, code, unexpected, expected) in metadataReasonCases {
        guard finiteMetadataFailure(stage: stage, errnoValue: code, unexpectedSize: unexpected) == expected else {
            print("FAIL finite-metadata-reason"); return false
        }
    }
    let transientPathFailure = FakeProcessStatus(values: [
        ProcessStatusSnapshot(complete: false, candidates: [], failureReason: .processPathDenied),
        ProcessStatusSnapshot(complete: true, candidates: []),
        ProcessStatusSnapshot(complete: true, candidates: [])
    ])
    let transientPathResult = CurrentExecutableAdmission.queryDetailed(transientPathFailure, executablePath: path,
        currentUID: uid, deadlineNanos: DispatchTime.now().uptimeNanoseconds + 1_000_000_000)
    guard transientPathResult == AdmissionQueryResult(status: .absent, reason: .completeStableEmptySnapshot),
          transientPathFailure.calls == 3 else { print("FAIL metadata-path-retry"); return false }
    let live = AdmissionProcessMetadata(pid: 77, uid: uid, start: 123, status: UInt32(SRUN))
    let zombie = AdmissionProcessMetadata(pid: 77, uid: uid, start: 123, status: UInt32(SZOMB))
    let reusedZombie = AdmissionProcessMetadata(pid: 77, uid: uid, start: 124, status: UInt32(SZOMB))
    let unknown = AdmissionProcessMetadata(pid: 77, uid: uid, start: 123, status: 99)
    guard classifyAdmissionProcess(pid: 77, first: zombie, second: zombie, executablePath: nil,
            currentUID: uid, targetPath: path) == .confirmedZombie,
          classifyAdmissionProcess(pid: 77, first: zombie, second: reusedZombie, executablePath: nil,
            currentUID: uid, targetPath: path) == .incomplete(.zombieIdentityUnconfirmed),
          classifyAdmissionProcess(pid: 77, first: zombie, second: live, executablePath: nil,
            currentUID: uid, targetPath: path) == .incomplete(.zombieIdentityUnconfirmed),
          classifyAdmissionProcess(pid: 77, first: unknown, second: unknown, executablePath: nil,
            currentUID: uid, targetPath: path) == .incomplete(.processStateUnknown),
          classifyAdmissionProcess(pid: 77, first: live, second: live, executablePath: .failure(.processPathNotFound),
            currentUID: uid, targetPath: path) == .incomplete(.processPathNotFound),
          classifyAdmissionProcess(pid: 77, first: live, second: live, executablePath: .success(path),
            currentUID: uid, targetPath: path) == .candidate(identity) else {
        print("FAIL process-state-zombie-admission"); return false
    }
    let deadline = DispatchTime.now().uptimeNanoseconds + 1_000_000_000
    let fullThenStable = FakeUIDProcessList(required: [8, 8], filled: [65_544, 8], pids: [[], [41, 42]])
    guard boundedUIDProcessList(fullThenStable, deadlineNanos: deadline) == .complete([41, 42]),
          fullThenStable.fillCalls == 2, fullThenStable.capacities.count == 2,
          fullThenStable.capacities[1] > fullThenStable.capacities[0] else { print("FAIL uid-list-full-then-stable"); return false }
    let shrunk = FakeUIDProcessList(required: [8], filled: [4], pids: [[51]])
    guard boundedUIDProcessList(shrunk, deadlineNanos: deadline) == .complete([51]) else { print("FAIL uid-list-shrunk"); return false }
    let growthExhausted = FakeUIDProcessList(required: [8], filled: [65_544, 131_080, 196_616])
    guard boundedUIDProcessList(growthExhausted, deadlineNanos: deadline) == .incomplete(.processListTruncatedOrGrown),
          growthExhausted.fillCalls == 3 else { print("FAIL uid-list-growth-exhausted"); return false }
    let atCap = FakeUIDProcessList(required: [16], filled: [16])
    guard boundedUIDProcessList(atCap, deadlineNanos: deadline, capacityLimit: 16,
                                slackBytes: 4) == .incomplete(.processListCapExceeded) else { print("FAIL uid-list-cap"); return false }
    let overCap = FakeUIDProcessList(required: [20], filled: [])
    guard boundedUIDProcessList(overCap, deadlineNanos: deadline, capacityLimit: 16,
                                slackBytes: 4) == .incomplete(.processListCapExceeded) else { print("FAIL uid-list-over-cap"); return false }
    let expired = FakeUIDProcessList(required: [8], filled: [4])
    guard boundedUIDProcessList(expired, deadlineNanos: DispatchTime.now().uptimeNanoseconds - 1) == .incomplete(.deadlineExpired),
          expired.requiredCalls == 0, expired.fillCalls == 0 else { print("FAIL uid-list-deadline"); return false }
    let request: JSON = ["query_id": String(repeating: "a", count: 32), "app_sha256": NativeChildController.pinnedApp,
        "source_sha256": String(repeating: "b", count: 64), "review_sha256": String(repeating: "c", count: 64),
        "readiness_sha256": String(repeating: "d", count: 64), "authority_sha256": String(repeating: "e", count: 64)]
    var queryCalls = 0
    let nativeCallsBefore = NativeSessionCallSpy.snapshot()
    var stored: JSON?
    do {
        try persistAdmissionOnlyQuery(request: request, query: {
            queryCalls += 1
            return AdmissionQueryResult(status: .incomplete, reason: .processMetadataUnavailable)
        }, write: { receipt in stored = receipt })
    } catch { return false }
    guard queryCalls == 1, NativeSessionCallSpy.snapshot() == nativeCallsBefore, let receipt = stored,
          receipt["status"] as? String == "incomplete",
          receipt["reason"] as? String == "process-metadata-unavailable",
          receipt["failure_stage"] as? String == "current-app-admission",
          let activity = receipt["native_activity"] as? JSON,
          activity["permission_queries"] as? Int == 0, activity["launches"] as? Int == 0,
          activity["key_events"] as? Int == 0, activity["captures"] as? Int == 0,
          activity["termination_attempts"] as? Int == 0,
          !receipt.keys.contains("pid"), !receipt.keys.contains("candidates") else { return false }
    return true
}

func offlineSuccessorSessionContract(rootPath: String, batchID: String, payloadPath: String) async -> Bool {
    let root = URL(fileURLWithPath: rootPath, isDirectory: true)
    do {
        let nativeCallsBefore = NativeSessionCallSpy.snapshot()
        let raw = try readPrivate(payloadPath)
        guard uniqueFlatKeys(raw), let payload = try JSONSerialization.jsonObject(with: raw) as? JSON else { return false }
        let sequence: Int
        if let rawSequence = payload["sequence"] {
            guard let parsedSequence = strictJSONInteger(rawSequence) else { return false }
            sequence = parsedSequence
        } else {
            sequence = 1
        }
        guard (1...2).contains(sequence) else { return false }
        guard payload["synthetic"] as? Bool == true,
              let fakeRequest = payload["request"] as? JSON else { return false }
        let priorAuditValid: Bool
        if sequence == 1 { priorAuditValid = false }
        else if let priorDigest = fakeRequest["first_audit_sha256"] as? String {
            priorAuditValid = validPriorSessionAudit(root: root, batchID: batchID, priorDigest: priorDigest,
                sourceSHA: fakeRequest["source_sha256"] as? String ?? "",
                reviewSHA: fakeRequest["review_sha256"] as? String ?? "",
                readinessSHA: fakeRequest["readiness_sha256"] as? String ?? "")
        } else { priorAuditValid = false }
        let claim = root.appendingPathComponent("claims/claim-\(sequence).json")
        let attempt = root.appendingPathComponent("session-\(sequence)-launch-attempt.json")
        let receipt = root.appendingPathComponent("controller-receipt-\(sequence).json")
        let result = try await runAuditedAdmittedSession(sequence: sequence, priorAuditValid: priorAuditValid,
            admission: { .absent }, run: { admittedSequence in
            try await runSuccessorClaimAsync(sequence: admittedSequence, batchID: batchID, claimURL: claim) { claimNumber in
            do {
                let value = try await runSharedSession(admittedSequence, environment: fakeSessionEnvironment(root: root,
                    request: fakeRequest, claimNumber: claimNumber, sequence: admittedSequence,
                    soleOwnedResults: payload["sole_owner_results"] as? [Bool] ?? [true],
                    failCapture: payload["fail_capture"] as? Bool == true))
                let fakeReceipt = recoverySessionReceipt(batchID: batchID, sequence: admittedSequence, request: fakeRequest,
                    publicSessions: [value.publicFacts], privateSessions: [value.privateFacts],
                    outcome: value.passed ? "session-pass" : "no-go",
                    blocker: value.passed ? NSNull() : "session-incomplete", synthetic: true)
                try writeExclusive(fakeReceipt, receipt.path)
                return claimNumber
            } catch { fputs("FAIL fake-adapter error=\(error)\n", stderr); throw error }
        }})
        let nativeCallsAfter = NativeSessionCallSpy.snapshot()
        guard result == sequence, nativeCallsAfter == nativeCallsBefore, FileManager.default.fileExists(atPath: attempt.path),
              FileManager.default.fileExists(atPath: receipt.path) else { return false }
        print("PASS successor-session-boundary claim=consumed receipt=durable fake-adapter=true native_calls=\(nativeCallsAfter - nativeCallsBefore)")
        return true
    } catch { fputs("FAIL successor-session-boundary error=\(error)\n", stderr); return false }
}

func fakeSessionImage(markerX: Int?, title: Bool) throws -> CGImage {
    let width = 80, height = 32
    var pixels = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height { for x in 0..<width {
        let offset = (y * width + x) * 4
        let white = title && y < 4
        let green = markerX.map { 4 <= y && y < 10 && $0 <= x && x < $0 + 2 } ?? false
        pixels[offset] = white ? 255 : 0; pixels[offset + 1] = white ? 255 : (green ? 220 : 0)
        pixels[offset + 2] = white ? 255 : 0; pixels[offset + 3] = 255
    }}
    let data = Data(pixels) as CFData
    guard let provider = CGDataProvider(data: data), let image = CGImage(width: width, height: height,
        bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4,
        space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue),
        provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent) else { throw HarnessError.processIdentity }
    return image
}

enum PrivateSessionFault: String {
    case none
    case ownershipDrift = "ownership-drift"
    case missingWindow = "missing-window"
    case ambiguousWindow = "ambiguous-window"
    case staleCapture = "stale-capture"
    case captureFailure = "capture-failure"
    case heldKey = "held-key"
    case lateCallback = "late-callback"
    case mainQueueCallbackTimeout = "main-queue-callback-timeout"
    case sessionTimeout = "session-timeout"
    case abnormalExit = "abnormal-exit"
    case unreapedChild = "unreaped-child"
    case writerFailure = "writer-failure"
    case launchTimeout = "launch-timeout"
    case pidDrift = "pid-drift"
    case uidDrift = "uid-drift"
    case startDrift = "start-drift"
    case executableDrift = "executable-drift"
    case ownershipPersistFailure = "ownership-persist-failure"
    case startNotAdvanced = "start-not-advanced"
    case baselineNotReady = "baseline-not-ready"
    case blockedCapturePreparation = "blocked-capture-preparation"
}

func fakeSessionEnvironment(root: URL, request: JSON, claimNumber: Int, sequence: Int = 1,
                           soleOwnedResults: [Bool] = [true], failCapture: Bool,
                           privateRoute: Bool = false,
                           consumePrivateClaim: Bool = false,
                           privateFault: PrivateSessionFault = .none) -> SessionEnvironment {
    final class FakeState {
        private let clockLock = NSLock()
        private var clock: UInt64 = 1_000_000_000
        private var heldDelay: UInt64 = 0
        var now: UInt64 { clockLock.lock(); defer { clockLock.unlock() }; return clock }
        var pendingDelay: UInt64 {
            get { clockLock.lock(); defer { clockLock.unlock() }; return heldDelay }
            set { clockLock.lock(); heldDelay = newValue; clockLock.unlock() }
        }
        @discardableResult func advanceTime(_ amount: UInt64) -> UInt64 {
            clockLock.lock(); defer { clockLock.unlock() }; clock += amount; return clock
        }
        func releaseTimestamp(deadline: UInt64) -> UInt64? {
            clockLock.lock(); defer { clockLock.unlock() }
            let delay = heldDelay + 10
            guard clock < deadline, deadline - clock > delay else { return nil }
            clock += delay; heldDelay = 0; return clock
        }
        var captures = 0
        var soleOwnerChecks = 0; var ownershipChecks = 0; var quitCalls = 0
        var timeoutAdvanced = false
        let soleOwnerResults: [Bool]
        let pid: Int32 = 12345; let token: UInt64 = 67890
        private let lock = NSLock(); private var dCaptureReached = false
        private let cleanupCondition = NSCondition()
        private var dCaptureWaiter: CheckedContinuation<Void, Never>?
        init(soleOwnerResults: [Bool], clockOrigin: UInt64) {
            self.soleOwnerResults = soleOwnerResults; self.clock = clockOrigin
        }
        func confirmsSoleOwner() -> Bool {
            defer { soleOwnerChecks += 1 }
            return soleOwnerResults[min(soleOwnerChecks, soleOwnerResults.count - 1)]
        }
        func waitForHeldCapture() async {
            await withCheckedContinuation { continuation in
                lock.lock()
                if dCaptureReached { lock.unlock(); continuation.resume(); return }
                dCaptureWaiter = continuation; lock.unlock()
            }
        }
        func heldCaptureDidComplete() {
            lock.lock(); dCaptureReached = true; let continuation = dCaptureWaiter; dCaptureWaiter = nil; lock.unlock()
            continuation?.resume()
        }
        func blockUntilOwnedCleanup() {
            cleanupCondition.lock()
            while quitCalls == 0 { cleanupCondition.wait() }
            cleanupCondition.unlock()
        }
        func noteQuit() {
            cleanupCondition.lock(); quitCalls += 1; cleanupCondition.broadcast(); cleanupCondition.unlock()
        }
    }
    // The private route exercises the real monotonic deadline supervisor and
    // key gate. Its fake clock shares that origin, while injected time advances
    // remain synthetic; legacy controls retain their fixed virtual origin.
    let state = FakeState(soleOwnerResults: soleOwnedResults,
        clockOrigin: privateRoute ? DispatchTime.now().uptimeNanoseconds : 1_000_000_000)
    let expected = request["expected"] as? [String: String] ?? [:]
    let executable = privateRoute ? ((request["app"] as? String) ??
        "/private/synthetic/RetroArch.app/Contents/MacOS/RetroArch") :
        "/Applications/RetroArch.app/Contents/MacOS/RetroArch"
    let module = (request["module"] as? String) ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("build/phase9-regression/genewhip_libretro.dylib").path
    let fixture = (request["fixture"] as? String) ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("fixtures/independent-game-v2/game.bin").path
    let config = (request["config"] as? String) ?? root.appendingPathComponent("retroarch.cfg").path
    let args = ["--config", config, "--libretro", module, fixture]
    return SessionEnvironment(launch: {
        if consumePrivateClaim {
            guard privateRoute, let batchID = request["batch_id"] as? String else {
                throw HarnessError.authorization
            }
            _ = try NativeChildAdapters.consumePrivateRouteClaim(
                root.appendingPathComponent("claims/claim-\(sequence).json"),
                sequence: sequence, batchID: batchID, synthetic: true)
        }
        let started = state.now; let deadline = started + 120_000_000_000
        let common: JSON = ["sequence": sequence, "claim_number": claimNumber, "executable": executable, "arguments": args,
            "app_sha256": expected["app_sha256"] ?? "", "module_sha256": expected["module_sha256"] ?? "",
            "config_sha256": expected["config_sha256"] ?? "", "fixture_sha256": expected["fixture_sha256"] ?? ""]
        var attempt: JSON = ["schema": privateRoute ? "private-route-launch-attempt.v1" : "child-launch-attempt.v1",
            "sequence": sequence, "claim_number": claimNumber,
            "executable": executable, "arguments": args, "app_sha256": expected["app_sha256"] ?? "",
            "module_sha256": expected["module_sha256"] ?? "", "config_sha256": expected["config_sha256"] ?? "",
            "fixture_sha256": expected["fixture_sha256"] ?? "", "deadline_ns": deadline]
        if privateRoute {
            attempt["policy"] = "D-22"
            for key in ["install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                        "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
                        "portable_marker_sha256"] { attempt[key] = expected[key] ?? "" }
        }
        try persistLaunchAttemptAndInvoke(attempt,
            root.appendingPathComponent("session-\(sequence)-launch-attempt.json").path,
            beforeLaunch: {
                if privateFault == .launchTimeout { state.advanceTime(121_000_000_000) }
                guard state.now < deadline - 2_000_000_000 else { throw HarnessError.deadline }
            },
            inject: { operation in
                if privateFault == .writerFailure && operation == .fileSync {
                    throw ReceiptWriteFailure(operation: operation, code: "io_error",
                        errnoValue: EIO, output: .incomplete)
                }
            }, launch: {})
        var owned = common; owned["schema"] = "child-owned-process.v1"; owned["pid"] = state.pid
        owned["uid"] = getuid(); owned["start_token"] = state.token; owned["launched_at_ns"] = started; owned["deadline_ns"] = deadline
        if privateRoute {
            owned["schema"] = "private-route-owned-process.v1"; owned["policy"] = "D-22"
            owned["arguments"] = args
            for key in ["install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                        "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
                        "portable_marker_sha256"] { owned[key] = expected[key] ?? "" }
        }
        do {
            try writeExclusive(owned, root.appendingPathComponent("session-\(sequence)-owned-process.json").path,
                inject: { operation in
                    if privateFault == .ownershipPersistFailure && operation == .fileSync {
                        throw ReceiptWriteFailure(operation: operation, code: "io_error",
                            errnoValue: EIO, output: .incomplete)
                    }
                })
        } catch let error as ReceiptWriteFailure {
            throw StageReceiptFailure(completed: "launch_invoked", failed: "ownership_persist",
                claim: "consumed", launch: "started", ownership: "unknown", terminal: "unknown",
                cleanup: "unknown", primary: error)
        }
        let lifecycleWorkDeadline = privateFault == .blockedCapturePreparation
            ? DispatchTime.now().uptimeNanoseconds + 100_000_000 : (privateRoute ? started + 110_000_000_000 : nil)
        let lifecycleSessionDeadline = deadline
        return (SessionChildFacts(pid: state.pid, uid: getuid(), startToken: state.token, executablePath: executable,
            launchedAtNanos: started, sessionDeadlineNanos: lifecycleSessionDeadline, opaque: state,
            workDeadlineNanos: lifecycleWorkDeadline,
            requestSHA256: fileSHA256(root.appendingPathComponent("request-\(sequence).json")),
            sourceSHA256: expected["source_sha256"], synthetic: true,
            deadlineReportWriter: privateRoute && (privateFault == .none || privateFault == .blockedCapturePreparation) ? { report in
                try writeExclusive(report, root.appendingPathComponent("session-\(sequence)-lifecycle-deadline.json").path)
            } : nil), claimNumber)
    }, soleOwned: { _ in
        if privateRoute { fatalError("D-22 route must never call global executable-admission adapter") }
        return state.confirmsSoleOwner()
    }, selectWindow: { _ in
        if privateFault == .missingWindow || privateFault == .ambiguousWindow { throw HarnessError.processIdentity }
        return SessionWindowFacts(id: 77, opaque: 77)
    }, capture: { child, window, name in
        if failCapture && state.captures == 1 { throw HarnessError.processIdentity }
        if privateFault == .blockedCapturePreparation && state.captures == 0 {
            state.blockUntilOwnedCleanup()
            throw HarnessError.deadline
        }
        if privateFault == .mainQueueCallbackTimeout {
            let operationDeadline = DispatchTime.now().uptimeNanoseconds + 20_000_000
            do {
                _ = try await boundedNativeCall(deadline: operationDeadline) { complete in
                    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(60)) {
                        complete(.success(()))
                    }
                }
                throw HarnessError.receipt
            } catch HarnessError.deadline {
                try await Task.sleep(nanoseconds: 60_000_000)
                throw HarnessError.deadline
            }
        }
        let specs: [(Int?, Bool)] = [(nil, privateFault != .baselineNotReady),
            (0, privateFault == .startNotAdvanced), (0, false), (20, false)]
        let (marker, title) = specs[state.captures]; state.captures += 1; state.advanceTime(10)
        let image = try fakeSessionImage(markerX: marker, title: title); let bytes = try NativeChildAdapters.png(image)
        try NativeChildAdapters.savePrivate(bytes, to: root.appendingPathComponent(name))
        if privateFault == .captureFailure && state.captures == 2 { throw HarnessError.processIdentity }
        let source = CGImageSourceCreateWithData(bytes as CFData, nil)
        guard let decoded = source.flatMap({ CGImageSourceCreateImageAtIndex($0, 0, nil) }) else { throw HarnessError.processIdentity }
        let hash = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        if privateFault == .lateCallback { state.advanceTime(121_000_000_000) }
        let captureTimestamp = privateFault == .staleCapture ? 0 : state.now
        let frame = SessionFrameFacts(digest: hash, timestampNanos: captureTimestamp, windowID: 77, ownerPID: state.pid,
            ownerStartToken: state.token, onScreen: true, sameRetainedWindow: true,
            titleWhitePixels: title ? 320 : 0,
            markerCenter: marker.map { (Double($0) + 0.5) / Double(decoded.width) })
        if state.captures == 3 {
            state.heldCaptureDidComplete()
            // Resume key-up between the timestamp snapshot and frame return.
            for _ in 0..<16 { await Task.yield() }
        }
        return frame
    }, keyDown: { child, _, edge, authorize in
        guard state.now < child.sessionDeadlineNanos else { throw HarnessError.deadline }
        var postedAt: UInt64?
        guard authorize({ let timestamp = state.advanceTime(10); postedAt = timestamp; return timestamp }),
              let postedAt else { throw HarnessError.deadline }
        return EventReceipt(edge: edge, targetPID: state.pid,
        targetStartToken: state.token, timestampNanos: postedAt, released: !privateRoute) },
    keyUp: { child, _, edge in
        guard let timestamp = state.releaseTimestamp(deadline: child.sessionDeadlineNanos) else { throw HarnessError.deadline }
        return EventReceipt(edge: edge, targetPID: state.pid,
        targetStartToken: state.token, timestampNanos: timestamp, released: true) },
    delay: { nanos in
        state.pendingDelay = privateFault == .heldKey ? 1_100_000_000 : nanos
        if nanos == 500_000_000 { await state.waitForHeldCapture() }
    }, stillOwns: { child in
        state.ownershipChecks += 1
        if privateFault == .sessionTimeout && !state.timeoutAdvanced {
            state.timeoutAdvanced = true
            state.advanceTime(121_000_000_000)
        }
        let changed = state.ownershipChecks >= 2
        let expected = ProcessStatusIdentity(pid: child.pid, uid: child.uid, start: child.startToken,
            path: child.executablePath)
        let observed: ProcessStatusIdentity? = privateFault == .ownershipDrift && changed ? nil :
            ProcessStatusIdentity(pid: child.pid + (privateFault == .pidDrift && changed ? 1 : 0),
                uid: child.uid + (privateFault == .uidDrift && changed ? 1 : 0),
                start: child.startToken + (privateFault == .startDrift && changed ? 1 : 0),
                path: child.executablePath + (privateFault == .executableDrift && changed ? ".changed" : ""))
        return ownsRetainedIdentity(expected: expected, observed: observed, retainedPID: child.pid,
            retainedPath: child.executablePath, running: true, currentUID: getuid())
    }, cleanupOwns: { child in
        let changed = state.ownershipChecks >= 2
        let expected = ProcessStatusIdentity(pid: child.pid, uid: child.uid, start: child.startToken,
            path: child.executablePath)
        let observed: ProcessStatusIdentity? = privateFault == .ownershipDrift && changed ? nil :
            ProcessStatusIdentity(pid: child.pid + (privateFault == .pidDrift && changed ? 1 : 0),
                uid: child.uid + (privateFault == .uidDrift && changed ? 1 : 0),
                start: child.startToken + (privateFault == .startDrift && changed ? 1 : 0),
                path: child.executablePath + (privateFault == .executableDrift && changed ? ".changed" : ""))
        return ownsRetainedIdentity(expected: expected, observed: observed, retainedPID: child.pid,
            retainedPath: child.executablePath, running: true, currentUID: getuid())
    }, quit: { child in
        guard state.now < child.sessionDeadlineNanos else { throw HarnessError.deadline }
        state.noteQuit()
    },
    finish: { _ in ChildTerminal(pid: state.pid, startToken: state.token, executablePath: executable,
        terminationReason: privateFault == .abnormalExit ? "uncaughtSignal" : "exit",
        terminationStatus: privateFault == .abnormalExit ? 1 : 0,
        timedOut: privateFault == .sessionTimeout || privateFault == .lateCallback ||
            privateFault == .mainQueueCallbackTimeout,
        cleanupConfirmed: privateFault != .unreapedChild && privateFault != .ownershipDrift &&
            privateFault != .pidDrift && privateFault != .uidDrift && privateFault != .startDrift &&
            privateFault != .executableDrift &&
            privateFault != .sessionTimeout && privateFault != .lateCallback) },
    traceHealthy: { true },
    now: { state.now }, configSHA256: expected["config_sha256"] ?? "",
    appSHA256: expected["app_sha256"] ?? "", moduleSHA256: expected["module_sha256"] ?? "",
    fixtureSHA256: expected["fixture_sha256"] ?? "",
    cleanupDispatch: privateRoute ? ({ (stage: String, facts: SessionChildFacts?, selected: SessionWindowFacts?) throws -> Void in
        let requestFile = root.appendingPathComponent("request-\(sequence).json")
        let requestBytes: Data
        if let current = try? readPrivate(requestFile.path) { requestBytes = current }
        else { requestBytes = try readPrivate(root.appendingPathComponent("request.json").path) }
        let requestSHA = SHA256.hash(data: requestBytes).map { String(format: "%02x", $0) }.joined()
        let sourceSHA = expected["source_sha256"] ?? requestSHA
        let controllerSHA = Bundle.main.executableURL.flatMap(fileSHA256) ?? requestSHA
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let now = DispatchTime.now().uptimeNanoseconds
        let deadline = facts?.workDeadlineNanos ?? now.addingReportingOverflow(2_000_000_000).partialValue
        let proof = try runCleanupDispatchHandshake(requestSHA256: requestSHA, sourceSHA256: sourceSHA,
            controllerSHA256: controllerSHA, nonce: nonce, workDeadline: deadline, validate: {
                guard DispatchTime.now().uptimeNanoseconds < deadline else { return false }
                if let facts {
                    guard facts.pid == state.pid, facts.startToken == state.token, facts.uid == getuid(),
                          facts.executablePath == executable else { return false }
                }
                if let selected { guard selected.id == 77, facts?.pid == state.pid else { return false } }
                return true
            })
        var record = cleanupDispatchHandshakeJSON(proof)
        record["stage"] = stage
        record["child_pid"] = facts?.pid as Any? ?? NSNull()
        record["child_start_token"] = facts?.startToken as Any? ?? NSNull()
        record["child_uid"] = facts?.uid as Any? ?? NSNull()
        record["child_executable"] = facts?.executablePath as Any? ?? NSNull()
        record["child_identity_retained"] = facts != nil
        record["window_id"] = selected.map { Int($0.id) as Any } ?? NSNull()
        record["window_owner_pid"] = selected == nil ? NSNull() : (facts?.pid as Any? ?? NSNull())
        record["window_on_screen"] = selected != nil
        record["same_retained_window"] = selected?.id == 77
        let file = root.appendingPathComponent("session-\(sequence)-cleanup-dispatch-\(stage)-\(nonce).json")
        try writeExclusive(record, file.path)
    }) : nil)
}

func offlinePrivateOwnedSessionContract(rootPath: String, requestPath: String) async -> Bool {
    let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
    do {
        let raw = try readPrivate(requestPath)
        guard uniqueFlatKeys(raw), let request = try JSONSerialization.jsonObject(with: raw) as? JSON,
              request["schema"] as? String == "private-route-session-contract.v1",
              let batchID = request["batch_id"] as? String,
              let expected = request["expected"] as? [String: String],
              expected["install_manifest_sha256"]?.count == 64,
              expected["reservation_sha256"]?.count == 64,
              let configPath = request["config"] as? String,
              URL(fileURLWithPath: configPath).standardizedFileURL == root.appendingPathComponent("retroarch.cfg").standardizedFileURL else {
            fputs("FAIL private-owned-child-session invalid request\n", stderr); return false
        }
        let env = fakeSessionEnvironment(root: root, request: request, claimNumber: 1,
                                         sequence: 1, failCapture: false, privateRoute: true)
        let result = try await runSharedSession(1, environment: env, policy: .privateOwnedChild)
        guard result.passed else {
            fputs("FAIL private-owned-child-session shared engine rejected\n", stderr)
            // Retained by the private test transcript before its temporary
            // directory is removed; never projected into a public result.
            if let facts = try? JSONSerialization.data(withJSONObject: result.privateFacts, options: [.sortedKeys]),
               let text = String(data: facts, encoding: .utf8) {
                fputs("PRIVATE synthetic-rejected-session \(text)\n", stderr)
            }
            return false
        }
        let projectRoot = root.deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        guard let appPath = request["app"] as? String,
              let modulePath = request["module"] as? String,
              let fixturePath = request["fixture"] as? String else {
            fputs("FAIL private-owned-child-session missing path bindings\n", stderr); return false
        }
        let executable = URL(fileURLWithPath: appPath)
        let config = URL(fileURLWithPath: configPath)
        let module = URL(fileURLWithPath: modulePath)
        let fixture = URL(fileURLWithPath: fixturePath)
        guard ChildLaunchSpec.privateOwnedPathsAreValid(projectRoot: projectRoot, privateRoot: root,
                executable: executable, config: config, module: module, fixture: fixture),
              !ChildLaunchSpec.privateOwnedPathsAreValid(projectRoot: root, privateRoot: root,
                executable: executable, config: config, module: module, fixture: fixture) else {
            fputs("FAIL private-owned-child-session project-root boundary\n", stderr); return false
        }
        guard let authority = request["authority"] as? JSON,
              let decision = request["decision"] as? JSON else { fputs("FAIL private-owned-child-session missing authorization\n", stderr); return false }
        let authorization = try ReviewedRouteAuthorization.validatePrivateRoute(
            authority: authority, decision: decision, expected: expected)
        let projected = projectPrivateRouteSession(result, authorization: authorization)
        let receipt = privateRouteSessionReceipt(batchID: batchID, sequence: 1, request: request,
            publicSessions: [projected.publicFacts], privateSessions: [projected.privateFacts],
            outcome: "session-pass", blocker: NSNull(), synthetic: true, launches: 1,
            keyEvents: 4, captures: 4)
        try writeExclusive(receipt, root.appendingPathComponent("controller-receipt-1.json").path)
        print("PASS private-owned-child-session shared_engine=true production_projection=true production_receipt=true project_root=true batch_root_rejected=true synthetic=true acceptance_eligible=false global_process_queries=0")
        return true
    } catch {
        fputs("FAIL private-owned-child-session \(error)\n", stderr)
        return false
    }
}

func offlineRecoveryFailureReceiptContract(requestPath: String, receiptPath: String, batchID: String) -> Bool {
    do {
        let raw = try readPrivate(requestPath)
        guard uniqueFlatKeys(raw), let request = try JSONSerialization.jsonObject(with: raw) as? JSON else { return false }
        let primary = ReceiptWriteFailure(operation: .fileSync, code: "io_error", errnoValue: EIO,
            output: .incomplete, secondary: [["operation": "file_close", "error_code": "io_error", "errno": EIO]])
        let failure = StageReceiptFailure(completed: "claim_consumed", failed: "launch_attempt_persist",
            claim: "consumed", launch: "not_invoked", ownership: "unknown", terminal: "unknown",
            cleanup: "not_needed", primary: primary)
        let record = stageFailureRecord(sequence: 1, failure: failure, provenance: "audited-native", synthetic: false)
        let receipt = recoverySessionReceipt(batchID: batchID, sequence: 1, request: request,
            publicSessions: [], privateSessions: [], outcome: "no-go", blocker: "session-incomplete",
            synthetic: false, stageFailure: record, activityKnown: false)
        try writeExclusive(receipt, receiptPath)
        return true
    } catch { return false }
}

func validPriorSessionAudit(root: URL, batchID: String, priorDigest: String, sourceSHA: String,
                            reviewSHA: String, readinessSHA: String) -> Bool {
    let path = root.appendingPathComponent("session-1-audit.json")
    let receiptPath = root.appendingPathComponent("controller-receipt-1.json")
    guard fileSHA256(path) == priorDigest, let receiptDigest = fileSHA256(receiptPath),
          let raw = try? readPrivate(path.path), uniqueFlatKeys(raw),
          let audit = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          Set(audit.keys) == Set(["schema", "batch_id", "sequence", "outcome", "synthetic", "acceptance_eligible",
                                  "audit_sha256", "controller_receipt_sha256", "source_sha256", "review_sha256", "readiness_sha256"]),
          audit["schema"] as? String == "recovery-session-audit.v1", audit["batch_id"] as? String == batchID,
          strictJSONInteger(audit["sequence"]) == 1, audit["outcome"] as? String == "pass",
          (audit["synthetic"] as? NSNumber).map({ CFGetTypeID($0) == CFBooleanGetTypeID() && !$0.boolValue }) == true,
          (audit["acceptance_eligible"] as? NSNumber).map({ CFGetTypeID($0) == CFBooleanGetTypeID() && !$0.boolValue }) == true,
          (audit["audit_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
          audit["controller_receipt_sha256"] as? String == receiptDigest,
          audit["source_sha256"] as? String == sourceSHA,
          audit["review_sha256"] as? String == reviewSHA, audit["readiness_sha256"] as? String == readinessSHA else { return false }
    return true
}

final class CompletionGate {
    private let lock = NSLock()
    private var completed = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !completed else { return false }
        completed = true
        return true
    }
    func isCompleted() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return completed
    }
    func beginStart() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return !completed
    }
}

final class NativeCallCallback<T> {
    private let lock = NSLock()
    private var startReturned = false
    private var pending: Result<T, Error>?
    private let gate: CompletionGate
    private let continuation: CheckedContinuation<T, Error>
    private let timer: DispatchSourceTimer
    private let boundary: PrivateNativeCallBoundary?
    private let deadline: UInt64

    init(gate: CompletionGate, continuation: CheckedContinuation<T, Error>,
         timer: DispatchSourceTimer, boundary: PrivateNativeCallBoundary?, deadline: UInt64) {
        self.gate = gate; self.continuation = continuation; self.timer = timer
        self.boundary = boundary; self.deadline = deadline
    }

    func receive(_ result: Result<T, Error>) {
        do { try boundary?.record(.callback) }
        catch { receiveFlushed(.failure(error)); return }
        guard let boundary else { receiveFlushed(result); return }
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let flushed = boundary.waitUntilFlushed(deadline: deadline)
            if flushed { receiveFlushed(result) }
            else { receiveFlushed(.failure(DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt)) }
        }
    }

    private func receiveFlushed(_ observed: Result<T, Error>) {
        lock.lock()
        if !startReturned { pending = observed; lock.unlock(); return }
        lock.unlock()
        complete(observed)
    }

    func markStartReturned() throws {
        try boundary?.record(.startReturned)
        if let boundary, !boundary.waitUntilFlushed(deadline: deadline) {
            throw DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt
        }
        lock.lock(); startReturned = true
        let result = pending; pending = nil
        lock.unlock()
        if let result { complete(result) }
    }

    private func complete(_ result: Result<T, Error>) {
        if gate.claim() {
            timer.cancel()
            continuation.resume(with: result)
        }
    }
}

func boundedNativeCall<T>(deadline: UInt64, boundary: PrivateNativeCallBoundary? = nil,
                          start: @escaping (@escaping (Result<T, Error>) -> Void) -> Void) async throws -> T {
    let now = DispatchTime.now().uptimeNanoseconds
    guard deadline > now else { throw HarnessError.deadline }
    return try await withCheckedThrowingContinuation { continuation in
        let gate = CompletionGate()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        let remaining = deadline - now
        timer.schedule(deadline: .now() + .nanoseconds(Int(min(remaining, UInt64(Int.max)))))
        timer.setEventHandler {
            if gate.claim() {
                timer.cancel()
                continuation.resume(throwing: HarnessError.deadline)
            }
            boundary?.recordBestEffort(.deadline)
        }
        timer.resume()
        NativeChildAdapters.enqueueNativeStart {
            guard !gate.isCompleted(), boundary?.isActive() ?? true,
                  DispatchTime.now().uptimeNanoseconds < deadline else {
                boundary?.recordBestEffort(.skipped); return
            }
            do {
                try boundary?.record(.startEntered)
                if let boundary, !boundary.waitUntilFlushed(deadline: deadline) {
                    if gate.claim() {
                        timer.cancel()
                        let failure: Error = DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt
                        continuation.resume(throwing: failure)
                    }
                    return
                }
                guard DispatchTime.now().uptimeNanoseconds < deadline,
                      boundary?.isActive() ?? true, gate.beginStart() else {
                    boundary?.recordBestEffort(.skipped); return
                }
                let callback = NativeCallCallback(gate: gate, continuation: continuation,
                                                  timer: timer, boundary: boundary, deadline: deadline)
                start { result in callback.receive(result) }
                try callback.markStartReturned()
            } catch {
                if gate.claim() {
                    timer.cancel()
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}

// Transform callback-owned framework objects before completing the timed call.
// A blocked getter/collection traversal cannot cancel the independent timer.
func boundedTransformedNativeCall<Input, Output>(deadline: UInt64,
    boundary: PrivateNativeCallBoundary?, transformStage: PrivateNativeStage,
    start: @escaping (@escaping (Result<Input, Error>) -> Void) -> Void,
    transform: @escaping (Input) throws -> Output) async throws -> Output {
    try await boundedNativeCall(deadline: deadline, boundary: boundary) { complete in
        start { result in
            do {
                guard DispatchTime.now().uptimeNanoseconds < deadline, boundary?.isActive() ?? true else {
                    throw HarnessError.deadline
                }
                let input = try result.get()
                try boundary?.diagnostics.record(stage: transformStage, phase: .entered, callIndex: boundary?.callIndex)
                let output = try transform(input)
                guard DispatchTime.now().uptimeNanoseconds < deadline, boundary?.isActive() ?? true else {
                    throw HarnessError.deadline
                }
                try boundary?.diagnostics.record(stage: transformStage, phase: .returned, callIndex: boundary?.callIndex)
                complete(.success(output))
            } catch { complete(.failure(error)) }
        }
    }
}

func boundedPreparedNativeCall<Prepared, Output>(deadline: UInt64,
    boundary: PrivateNativeCallBoundary?, preparationStage: PrivateNativeStage,
    authorize: @escaping () -> Bool,
    prepare: @escaping () throws -> Prepared,
    invoke: @escaping (Prepared, @escaping (Result<Output, Error>) -> Void) -> Void) async throws -> Output {
    try await boundedNativeCall(deadline: deadline, boundary: boundary) { complete in
        do {
            try boundary?.diagnostics.record(stage: preparationStage, phase: .entered, callIndex: boundary?.callIndex)
            if let boundary, !boundary.waitUntilFlushed(deadline: deadline) {
                throw DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt
            }
            guard DispatchTime.now().uptimeNanoseconds < deadline, boundary?.isActive() ?? true else {
                throw HarnessError.deadline
            }
            guard authorize() else { throw HarnessError.processIdentity }
            let prepared = try prepare()
            try boundary?.diagnostics.record(stage: preparationStage, phase: .returned, callIndex: boundary?.callIndex)
            if let boundary, !boundary.waitUntilFlushed(deadline: deadline) {
                throw DispatchTime.now().uptimeNanoseconds >= deadline ? HarnessError.deadline : HarnessError.receipt
            }
            guard DispatchTime.now().uptimeNanoseconds < deadline else {
                complete(.failure(HarnessError.deadline)); return
            }
            guard boundary?.isActive() ?? true else { complete(.failure(HarnessError.receipt)); return }
            guard authorize() else { complete(.failure(HarnessError.processIdentity)); return }
            invoke(prepared, complete)
        } catch { complete(.failure(error)) }
    }
}

func offlineLateCallbackContract() async -> Bool {
    var continuedAfterDeadline = false
    do {
        let deadline = DispatchTime.now().uptimeNanoseconds + 20_000_000
        _ = try await boundedNativeCall(deadline: deadline) { complete in
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(60)) {
                complete(.success(1))
            }
        } as Int
        continuedAfterDeadline = true
    } catch HarnessError.deadline {
        try? await Task.sleep(nanoseconds: 80_000_000)
    } catch {
        return false
    }
    return !continuedAfterDeadline
}

func waitForDiagnosticDrain(_ diagnostics: PrivateStageDiagnostics) async -> Bool {
    for _ in 0..<250 {
        if diagnostics.isQuiescent() { return true }
        try? await Task.sleep(nanoseconds: 2_000_000)
    }
    return diagnostics.isQuiescent()
}

func offlineBlockingNativeStartContract(root: URL) async -> Bool {
    let diagnostics = PrivateStageDiagnostics(root: root, sequence: 1)
    guard let boundary = try? diagnostics.beginCall(.blockingStartContract) else { return false }
    let startReturned = DispatchSemaphore(value: 0)
    let began = DispatchTime.now().uptimeNanoseconds
    let sessionDeadline = began + 1_000_000_000
    let windowLookupEnd = began + 100_000_000
    var returnedDeadline = false
    do {
        _ = try await boundedNativeCall(deadline: min(sessionDeadline, windowLookupEnd), boundary: boundary) { _ in
            Thread.sleep(forTimeInterval: 0.15)
            startReturned.signal()
        } as Int
        return false
    } catch HarnessError.deadline {
        returnedDeadline = DispatchTime.now().uptimeNanoseconds - began < 500_000_000
    } catch { return false }
    diagnostics.seal()
    do { try diagnostics.writeSealedIndex() } catch { return false }
    guard let frozen = try? diagnostics.sealedSnapshotData(), windowLookupEnd < sessionDeadline,
          returnedDeadline, startReturned.wait(timeout: .now() + 1) == .success,
          frozen == (try? diagnostics.sealedSnapshotData()),
          let records = try? diagnostics.readAcceptedRecords(), !records.isEmpty else { return false }
    let phases = records.compactMap { $0["phase"] as? String }
    guard phases.contains("start-entered"), phases.allSatisfy({ ["deadline", "start-entered"].contains($0) }),
          records.allSatisfy({ $0["stage"] as? String == "blocking-start-contract" &&
              $0["sequence"] as? Int == 1 && $0["synthetic"] as? Bool == true &&
              $0["acceptance_eligible"] as? Bool == false }) else { return false }
    // Scratch is never discovered or promoted by a directory scan.
    do { try writeExclusive(["unaccepted": true], root.appendingPathComponent("unaccepted-scratch.json").path) }
    catch { return false }
    guard frozen == (try? diagnostics.sealedSnapshotData()),
          (try? diagnostics.readAcceptedRecords().count) == records.count else { return false }

    let callbackDiagnostics = PrivateStageDiagnostics(root: root, sequence: 2)
    guard let callbackBoundary = try? callbackDiagnostics.beginCall(.blockingStartContract) else { return false }
    do {
        let value = try await boundedNativeCall(deadline: DispatchTime.now().uptimeNanoseconds + 1_000_000_000,
                                                boundary: callbackBoundary) { complete in complete(.success(7)) } as Int
        guard value == 7 else { return false }
    } catch { return false }
    callbackDiagnostics.seal()
    do { try callbackDiagnostics.writeSealedIndex() } catch { return false }
    guard let callbackRecords = try? callbackDiagnostics.readAcceptedRecords(), callbackRecords.count == 3,
          Set(callbackRecords.compactMap { $0["phase"] as? String }) == ["callback", "start-entered", "start-returned"] else { return false }
    // The frozen allowlist also detects tampering with a referenced blob.
    guard let snapshot = callbackDiagnostics.sealedSnapshot(), let entries = snapshot["records"] as? [JSON],
          let firstName = entries.first?["blob"] as? String else { return false }
    let referencedBlob = root.appendingPathComponent(firstName)
    do {
        let original = try readPrivate(referencedBlob.path)
        try Data("changed".utf8).write(to: referencedBlob)
        var rejected = false
        do { _ = try callbackDiagnostics.readAcceptedRecords() } catch { rejected = true }
        try original.write(to: referencedBlob)
        guard rejected else { return false }
    } catch { return false }

    let capped = PrivateStageDiagnostics(root: root, sequence: 3, eventCap: 2)
    do {
        try capped.record(stage: .ownershipValidation, phase: .entered)
        try capped.record(stage: .ownershipValidation, phase: .returned)
        try capped.record(stage: .ownershipValidation, phase: .entered)
        return false
    } catch { }
    guard await waitForDiagnosticDrain(capped) else { capped.seal(); return false }
    capped.seal()
    do { try capped.writeSealedIndex() } catch { return false }
    guard let cappedRecords = try? capped.readAcceptedRecords(), cappedRecords.count <= 2,
          capped.sealedSnapshot()?["failed"] as? Bool == true,
          capped.sealedSnapshot()?["complete"] as? Bool == false else { return false }
    let callCapped = PrivateStageDiagnostics(root: root, sequence: 10, callCap: 1)
    do {
        _ = try callCapped.beginCall(.blockingStartContract)
        _ = try callCapped.beginCall(.blockingStartContract)
        return false
    } catch { callCapped.seal() }
    guard callCapped.sealedSnapshot()?["failed"] as? Bool == true,
          callCapped.sealedSnapshot()?["complete"] as? Bool == false else { return false }

    let writerFault = PrivateStageDiagnostics(root: root, sequence: 4)
    let collision = root.appendingPathComponent(".session-4-native-boundary-1.blob")
    do { try writeExclusive(["collision": true], collision.path) } catch { return false }
    guard let writerBoundary = try? writerFault.beginCall(.blockingStartContract) else { return false }
    var startInvoked = false
    do {
        _ = try await boundedNativeCall(deadline: DispatchTime.now().uptimeNanoseconds + 1_000_000_000,
                                        boundary: writerBoundary) { complete in
            startInvoked = true; complete(.success(1))
        } as Int
        return false
    } catch { writerFault.seal(); guard !startInvoked else { return false } }
    do { try writerFault.writeSealedIndex() } catch { return false }
    guard let collisionBytes = try? readPrivate(collision.path),
          let collisionRecord = try? JSONSerialization.jsonObject(with: collisionBytes) as? JSON,
          collisionRecord["collision"] as? Bool == true,
          await offlineDiagnosticsFailureCleanupContract(root: root) else { return false }

    final class BlockingWriterState {
        private let condition = NSCondition()
        private var released = false
        private var entered = false
        func write(_ record: JSON, _ path: URL) throws {
            condition.lock(); entered = true
            while !released { condition.wait() }
            condition.unlock()
            try writeExclusive(record, path.path)
        }
        func releaseAll() { condition.lock(); released = true; condition.broadcast(); condition.unlock() }
        var didEnter: Bool { condition.lock(); defer { condition.unlock() }; return entered }
    }
    final class LockedFlag {
        private let lock = NSLock(); private var value = false
        func set() { lock.lock(); value = true; lock.unlock() }
        var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    }
    let blockedRoot = root.appendingPathComponent("blocked-writer", isDirectory: true)
    do { try FileManager.default.createDirectory(at: blockedRoot, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]) } catch { return false }
    let blockedWriter = BlockingWriterState()
    defer { blockedWriter.releaseAll() }
    let blockedDiagnostics = PrivateStageDiagnostics(root: blockedRoot, sequence: 5, writer: blockedWriter.write)
    guard let blockedBoundary = try? blockedDiagnostics.beginCall(.blockingStartContract) else { return false }
    let startedFlag = LockedFlag()
    let blockedBegan = DispatchTime.now().uptimeNanoseconds
    do {
        _ = try await boundedNativeCall(deadline: blockedBegan + 100_000_000, boundary: blockedBoundary) { complete in
            startedFlag.set(); complete(.success(1))
        } as Int
        return false
    } catch HarnessError.deadline { } catch { return false }
    let returnedPromptly = DispatchTime.now().uptimeNanoseconds - blockedBegan < 500_000_000
    guard returnedPromptly, blockedWriter.didEnter else { return false }
    blockedDiagnostics.seal()
    guard let beforeRelease = try? blockedDiagnostics.sealedSnapshotData(),
          blockedDiagnostics.sealedSnapshot()?["complete"] as? Bool == false else { return false }
    do { try blockedDiagnostics.writeSealedIndex() } catch { return false }
    let indexPath = blockedRoot.appendingPathComponent("session-5-native-boundary-index.json")
    guard let savedIndex = try? readPrivate(indexPath.path) else { return false }
    blockedWriter.releaseAll()
    guard await waitForDiagnosticDrain(blockedDiagnostics), !startedFlag.isSet,
          beforeRelease == (try? blockedDiagnostics.sealedSnapshotData()),
          savedIndex == (try? readPrivate(indexPath.path)),
          (try? blockedDiagnostics.readAcceptedRecords().count) == 0 else { return false }
    // Occupy the production serial SDK lane, queue a second caller with an
    // earlier deadline, and prove expiry prevents invocation after release.
    let laneEntered = DispatchSemaphore(value: 0)
    let laneRelease = DispatchSemaphore(value: 0)
    NativeChildAdapters.enqueueNativeStart {
        laneEntered.signal()
        laneRelease.wait()
    }
    guard laneEntered.wait(timeout: .now() + 1) == .success else { return false }
    let queuedDiagnostics = PrivateStageDiagnostics(root: root, sequence: 11)
    guard let queuedBoundary = try? queuedDiagnostics.beginCall(.blockingStartContract) else { return false }
    let queuedInvocation = LockedFlag()
    let queuedDeadline = DispatchTime.now().uptimeNanoseconds + 80_000_000
    let queuedCall = Task {
        do {
            _ = try await boundedNativeCall(deadline: queuedDeadline, boundary: queuedBoundary) { complete in
                queuedInvocation.set(); complete(.success(1))
            } as Int
            return false
        } catch HarnessError.deadline { return true }
        catch { return false }
    }
    let queuedBarrier = DispatchSemaphore(value: 0)
    NativeChildAdapters.enqueueNativeStart { queuedBarrier.signal() }
    guard await queuedCall.value else { laneRelease.signal(); return false }
    laneRelease.signal()
    guard queuedBarrier.wait(timeout: .now() + 1) == .success,
          !queuedInvocation.isSet else { return false }
    queuedDiagnostics.seal()
    do { try queuedDiagnostics.writeSealedIndex() } catch { return false }
    guard await offlineBlockedLifecycleCleanupContract(root: root) else { return false }
    return await offlineBlockedCapturePreparationContract(root: root)
}

func offlineBlockedCapturePreparationContract(root: URL) async -> Bool {
    final class HeldPreparation {
        private let condition = NSCondition()
        private var entered = false
        private var released = false
        let returned = DispatchSemaphore(value: 0)
        func prepare() -> Int {
            condition.lock(); entered = true
            while !released { condition.wait() }
            condition.unlock(); returned.signal()
            return 7
        }
        func release() { condition.lock(); released = true; condition.broadcast(); condition.unlock() }
        var didEnter: Bool { condition.lock(); defer { condition.unlock() }; return entered }
    }
    final class Counts {
        private let lock = NSLock(); private var values: [String: Int] = [:]
        func bump(_ key: String) -> Int { lock.lock(); defer { lock.unlock() }; values[key, default: 0] += 1; return values[key, default: 0] }
        func get(_ key: String) -> Int { lock.lock(); defer { lock.unlock() }; return values[key, default: 0] }
    }
    for snapshotRead in [false, true] {
    for blockedCapture in 1...2 {
        let directory = snapshotRead ? "blocked-window-snapshot-\(blockedCapture)" : "blocked-image-preparation-\(blockedCapture)"
        let diagnosticRoot = root.appendingPathComponent(directory, isDirectory: true)
        do { try FileManager.default.createDirectory(at: diagnosticRoot, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]) } catch { return false }
        let sequence = (snapshotRead ? 20 : 10) + blockedCapture
        let diagnostics = PrivateStageDiagnostics(root: diagnosticRoot, sequence: sequence)
        let counts = Counts(); let held = HeldPreparation()
        defer { held.release() }
        let began = DispatchTime.now().uptimeNanoseconds
        let facts = SessionChildFacts(pid: 4242, uid: getuid(), startToken: 77, executablePath: "/synthetic/child",
            launchedAtNanos: began, sessionDeadlineNanos: began + 10_000_000_000, opaque: "owned-test-child",
            workDeadlineNanos: (!snapshotRead && blockedCapture == 1) ? began + 100_000_000 : began + 3_000_000_000)
        let lifecycle = makePrivateOwnedLifecycleAdapters(diagnostics: diagnostics,
            identity: { _ in true }, now: { DispatchTime.now().uptimeNanoseconds },
            normalQuit: { _ in counts.bump("quit") }, finishProcess: { _ in
                counts.bump("finish")
                return ChildTerminal(pid: 4242, startToken: 77, executablePath: "/synthetic/child",
                    terminationReason: "exit", terminationStatus: 0, timedOut: false, cleanupConfirmed: true)
            })
        let environment = SessionEnvironment(
            launch: { (facts, 1) }, soleOwned: { _ in true },
            selectWindow: { _ in SessionWindowFacts(id: 77, opaque: "window") },
            capture: { child, window, _ in
                let captureIndex = counts.bump("capture")
                let boundary = try diagnostics.beginCall(.screenshotImage)
                let value: Int
                if snapshotRead {
                    value = try await boundedTransformedNativeCall(
                        deadline: DispatchTime.now().uptimeNanoseconds + 150_000_000,
                        boundary: boundary, transformStage: .windowSnapshot,
                        start: { complete in complete(.success(7)) },
                        transform: { input in
                            let result = captureIndex == blockedCapture ? held.prepare() : input
                            return result
                        })
                } else {
                value = try await boundedPreparedNativeCall(
                    deadline: DispatchTime.now().uptimeNanoseconds + 150_000_000,
                    boundary: boundary, preparationStage: .screenshotPreparation, authorize: { true },
                    prepare: { captureIndex == blockedCapture ? held.prepare() : 7 },
                    invoke: { prepared, complete in counts.bump("invoke"); complete(.success(prepared)) })
                }
                if snapshotRead { counts.bump("invoke") }
                guard value == 7 else { throw HarnessError.receipt }
                return SessionFrameFacts(digest: String(repeating: "e", count: 64),
                    timestampNanos: DispatchTime.now().uptimeNanoseconds, windowID: window.id,
                    ownerPID: child.pid, ownerStartToken: child.startToken, onScreen: true,
                    sameRetainedWindow: true, titleWhitePixels: captureIndex == 1 ? 400 : 0, markerCenter: 0.1)
            },
            keyDown: { child, _, edge, authorize in
                try await NativeChildAdapters.withTraceBarrier(diagnostics: diagnostics,
                    deadline: child.sessionDeadlineNanos, identity: { true }) {
                        guard authorize({ counts.bump("down"); return DispatchTime.now().uptimeNanoseconds }) else {
                            throw HarnessError.deadline
                        }
                        return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                            timestampNanos: DispatchTime.now().uptimeNanoseconds, released: false)
                    }
            },
            keyUp: { child, _, edge in
                counts.bump("up")
                return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                    timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
            }, delay: { nanos in try await Task.sleep(nanoseconds: min(nanos, 10_000_000)) },
            stillOwns: lifecycle.stillOwns, cleanupOwns: lifecycle.cleanupOwns,
            quit: lifecycle.quit, finish: lifecycle.finish, traceHealthy: lifecycle.traceHealthy,
            now: { DispatchTime.now().uptimeNanoseconds }, configSHA256: String(repeating: "a", count: 64),
            appSHA256: String(repeating: "b", count: 64), moduleSHA256: String(repeating: "c", count: 64),
            fixtureSHA256: String(repeating: "d", count: 64))
        let result: NativeSessionResult
        if !snapshotRead && blockedCapture == 1 {
            let completed = DispatchSemaphore(value: 0)
            let status = ExitCodeBox()
            Task.detached {
                do { status.set(try await runSharedSession(1, environment: environment,
                    policy: .privateOwnedChild).passed ? 0 : 1) }
                catch { status.set(-1) }
                completed.signal()
            }
            let cleanupLimit = DispatchTime.now().uptimeNanoseconds + 300_000_000
            while (counts.get("quit") == 0 || counts.get("finish") == 0) &&
                  DispatchTime.now().uptimeNanoseconds < cleanupLimit {
                Thread.sleep(forTimeInterval: 0.005)
            }
            guard held.didEnter, counts.get("quit") == 1, counts.get("finish") == 1,
                  completed.wait(timeout: .now()) == .timedOut else {
                fputs("FAIL preparation-independent-cleanup entered=\(held.didEnter) quit=\(counts.get("quit")) finish=\(counts.get("finish"))\n", stderr)
                held.release(); return false
            }
            while DispatchTime.now().uptimeNanoseconds < began + 200_000_000 {
                Thread.sleep(forTimeInterval: 0.002)
            }
            held.release()
            guard completed.wait(timeout: .now() + 1) == .success, status.get() == 1 else {
                fputs("FAIL preparation-session-join status=\(status.get())\n", stderr); return false
            }
            result = NativeSessionResult(publicFacts: [:], privateFacts: [:], passed: false)
        } else {
            do { result = try await runSharedSession(1, environment: environment, policy: .privateOwnedChild) }
            catch { diagnostics.seal(); return false }
        }
        diagnostics.seal()
        guard !result.passed, held.didEnter, counts.get("quit") == 1, counts.get("finish") == 1,
              counts.get("invoke") == blockedCapture - 1,
              counts.get("down") == blockedCapture - 1, counts.get("up") == blockedCapture - 1,
              DispatchTime.now().uptimeNanoseconds - began < 1_000_000_000,
              let beforeRelease = try? diagnostics.sealedSnapshotData(),
              let records = try? diagnostics.readAcceptedRecords(),
              records.contains(where: { $0["stage"] as? String == (snapshotRead ? "window-snapshot" : "screenshot-preparation") &&
                  $0["phase"] as? String == "entered" }) else {
            fputs("FAIL preparation-observation snapshot=\(snapshotRead) capture=\(blockedCapture) entered=\(held.didEnter) quit=\(counts.get("quit")) finish=\(counts.get("finish")) invoke=\(counts.get("invoke")) down=\(counts.get("down")) up=\(counts.get("up"))\n", stderr)
            return false
        }
        do { try diagnostics.writeSealedIndex() } catch {
            fputs("FAIL preparation-index-write\n", stderr); return false
        }
        held.release()
        guard held.returned.wait(timeout: .now() + 1) == .success,
              await waitForDiagnosticDrain(diagnostics),
              counts.get("invoke") == blockedCapture - 1,
              beforeRelease == (try? diagnostics.sealedSnapshotData()) else {
            fputs("FAIL preparation-late-worker snapshot=\(snapshotRead) capture=\(blockedCapture) invoke=\(counts.get("invoke"))\n", stderr); return false
        }
    }
    }
    final class Authority {
        private let lock = NSLock(); private var owned = true
        func revoke() { lock.lock(); owned = false; lock.unlock() }
        var isOwned: Bool { lock.lock(); defer { lock.unlock() }; return owned }
    }
    let authority = Authority()
    var invokedAfterIdentityChange = false
    do {
        let _: Int = try await boundedPreparedNativeCall(
            deadline: DispatchTime.now().uptimeNanoseconds + 1_000_000_000,
            boundary: nil, preparationStage: .screenshotPreparation, authorize: { authority.isOwned },
            prepare: { authority.revoke(); return 7 }, invoke: { _, complete in
                invokedAfterIdentityChange = true; complete(.success(7))
            })
        return false
    } catch HarnessError.processIdentity { } catch { return false }
    return !invokedAfterIdentityChange
}

func offlineDiagnosticsFailureCleanupContract(root: URL) async -> Bool {
    final class Counters { var cleanup = 0; var finish = 0; var select = 0; var capture = 0; var key = 0; var native = 0 }
    let counters = Counters()
    let cleanupRoot = root.appendingPathComponent("cleanup-fault", isDirectory: true)
    do { try FileManager.default.createDirectory(at: cleanupRoot, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]) } catch { return false }
    let diagnostics = PrivateStageDiagnostics(root: cleanupRoot, sequence: 99,
        writer: { record, path in
            if record["stage"] as? String == "shareable-content" &&
               record["phase"] as? String == "start-entered" { throw HarnessError.receipt }
            try writeExclusive(record, path.path)
        })
    let now = DispatchTime.now().uptimeNanoseconds
    let child = SessionChildFacts(pid: 4242, uid: getuid(), startToken: 77, executablePath: "/synthetic/child",
        launchedAtNanos: now, sessionDeadlineNanos: now + 5_000_000_000, opaque: "owned-test-child")
    let lifecycle = makePrivateOwnedLifecycleAdapters(diagnostics: diagnostics,
        identity: { _ in true }, now: { DispatchTime.now().uptimeNanoseconds },
        normalQuit: { _ in counters.cleanup += 1 },
        finishProcess: { _ in
            counters.finish += 1
            return ChildTerminal(pid: 4242, startToken: 77, executablePath: "/synthetic/child",
                terminationReason: "exit", terminationStatus: 0, timedOut: false, cleanupConfirmed: true)
        })
    let env = SessionEnvironment(
        launch: { (child, 1) }, soleOwned: { _ in true },
        selectWindow: { facts in
            counters.select += 1
            let boundary = try NativeChildAdapters.nativeCallBoundary(diagnostics, operation: .shareableContent)
            _ = try await boundedNativeCall(deadline: min(facts.sessionDeadlineNanos,
                DispatchTime.now().uptimeNanoseconds + 100_000_000), boundary: boundary) { complete in
                counters.native += 1; complete(.success(1))
            } as Int
            throw HarnessError.receipt
        },
        capture: { _, _, _ in counters.capture += 1; throw HarnessError.receipt },
        keyDown: { _, _, edge, authorize in
            guard authorize({ counters.key += 1; return now }) else { throw HarnessError.deadline }
            return EventReceipt(edge: edge, targetPID: 4242, targetStartToken: 77,
                timestampNanos: now, released: false)
        },
        keyUp: { _, _, edge in counters.key += 1; return EventReceipt(edge: edge, targetPID: 4242,
            targetStartToken: 77, timestampNanos: now, released: true) },
        delay: { _ in },
        stillOwns: lifecycle.stillOwns, cleanupOwns: lifecycle.cleanupOwns,
        quit: lifecycle.quit, finish: lifecycle.finish, traceHealthy: lifecycle.traceHealthy,
        now: { DispatchTime.now().uptimeNanoseconds }, configSHA256: String(repeating: "a", count: 64),
        appSHA256: String(repeating: "b", count: 64), moduleSHA256: String(repeating: "c", count: 64),
        fixtureSHA256: String(repeating: "d", count: 64))
    do {
        let result = try await runSharedSession(1, environment: env, policy: .privateOwnedChild)
        diagnostics.seal()
        let valid = !result.passed && counters.cleanup == 1 && counters.finish == 1 && counters.select == 1 &&
            counters.native == 0 && counters.capture == 0 && counters.key == 0
        if !valid { fputs("FAIL trace-cleanup no_go=\(!result.passed) quit=\(counters.cleanup) finish=\(counters.finish) select=\(counters.select) native=\(counters.native) capture=\(counters.capture) key=\(counters.key)\n", stderr) }
        return valid
    } catch { diagnostics.seal(); return false }
}

func offlineOwnedLifecycleRefusalAndIdempotencyContract() -> Bool {
    guard offlineBlockedNormalCloseObservationContract() else { return false }
    let now = DispatchTime.now().uptimeNanoseconds
    let unresolved = ChildTerminal(pid: 4242, startToken: 77, executablePath: "/synthetic/child",
        terminationReason: "unknown", terminationStatus: nil, timedOut: true, cleanupConfirmed: false)
    var cleanupCalls = 0
    let guardValue = OwnedLifecycleDeadlineGuard(deadline: now + 1_000_000_000) { _ in
        cleanupCalls += 1
        return unresolved
    }
    guardValue.arm()
    guard guardValue.requestCleanup(trigger: "operation-deadline")?.cleanupConfirmed == false,
          guardValue.requestCleanup(trigger: "session-deadline")?.terminationReason == "unknown",
          cleanupCalls == 1, !guardValue.cancel() else { return false }

    var cancelledCleanupCalls = 0
    let cancelled = OwnedLifecycleDeadlineGuard(deadline: now + 1_000_000_000) { _ in
        cancelledCleanupCalls += 1
        return unresolved
    }
    guard cancelled.cancel(), cancelled.requestCleanup(trigger: "operation-deadline") == nil,
          cancelledCleanupCalls == 0 else { return false }

    let window = SessionWindowFacts(id: 77, opaque: "retained-window")
    let keys = OwnedKeyReleaseObligations()
    guard keys.arm(.dDown, window: window, workDeadline: now + 2_000_000_000,
        expectedPID: 4242, expectedStartToken: 77, sessionDeadline: now + 3_000_000_000,
        intendedHold: 50_000_000, release: {
        EventReceipt(edge: .dUp, targetPID: 4242, targetStartToken: 77,
            timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
    }) else { return false }
    guard keys.authorizeDown(.dDown, post: { now }) else { return false }
    guard keys.release(.dDown)?.edge == .dUp, keys.release(.dDown)?.edge == .dUp,
          keys.claimAll().isEmpty, keys.releaseEvidence().count == 1 else { return false }

    let revoked = OwnedKeyReleaseObligations()
    var lateDownCalls = 0
    guard revoked.arm(.enterDown, window: window, workDeadline: now + 1_000_000_000,
        expectedPID: 4242, expectedStartToken: 77, sessionDeadline: now + 2_000_000_000,
        intendedHold: 50_000_000, release: {
        EventReceipt(edge: .enterUp, targetPID: 4242, targetStartToken: 77,
            timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
    }) else { return false }
    guard revoked.claimAll().isEmpty,
          !revoked.authorizeDown(.enterDown, post: { lateDownCalls += 1; return now }),
          !revoked.arm(.dDown, window: window, workDeadline: now + 2_000_000_000,
            expectedPID: 4242, expectedStartToken: 77, sessionDeadline: now + 3_000_000_000,
            intendedHold: 200_000_000, release: { throw HarnessError.receipt }),
          lateDownCalls == 0 else { return false }

    for intendedHold: UInt64 in [200_000_000, 500_000_000] {
    let stalledCoordinator = OwnedKeyReleaseObligations()
    let downAt = DispatchTime.now().uptimeNanoseconds
    let releaseReturned = DispatchSemaphore(value: 0)
    guard stalledCoordinator.arm(.dDown, window: window, workDeadline: downAt + 5_000_000_000,
        expectedPID: 4242, expectedStartToken: 77, sessionDeadline: downAt + 10_000_000_000,
        intendedHold: intendedHold, release: {
        let receipt = EventReceipt(edge: .dUp, targetPID: 4242, targetStartToken: 77,
            timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
        releaseReturned.signal(); return receipt
    }) else { return false }
    guard stalledCoordinator.authorizeDown(.dDown, post: { downAt }) else { return false }
    // No coordinator Task or SDK/writer queue is allowed to drive this edge.
    guard releaseReturned.wait(timeout: .now() + 0.9) == .success,
          stalledCoordinator.release(.dDown) != nil else { return false }
    let timedRelease = stalledCoordinator.releaseEvidence().first
    guard let timedRelease, timedRelease["released"] as? Bool == true,
          let due = timedRelease["due_ns"] as? UInt64,
          let attempted = timedRelease["attempted_ns"] as? UInt64,
          attempted >= downAt + intendedHold, attempted - downAt <= 1_000_000_000,
          due - downAt == 1_000_000_000 else { return false }
    }

    // Cleanup must remain callable while a post callback is still unreturned.
    // It cannot invent an up receipt or claim the in-flight operation stopped.
    let posting = OwnedKeyReleaseObligations()
    let postEntered = DispatchSemaphore(value: 0), allowPostReturn = DispatchSemaphore(value: 0)
    let postReturned = DispatchSemaphore(value: 0), upReturned = DispatchSemaphore(value: 0)
    let postResult = ExitCodeBox()
    let postingStart = DispatchTime.now().uptimeNanoseconds
    guard posting.arm(.dDown, window: window, workDeadline: postingStart + 2_000_000_000,
        expectedPID: 4242, expectedStartToken: 77, sessionDeadline: postingStart + 3_000_000_000,
        intendedHold: 500_000_000, release: {
            upReturned.signal()
            return EventReceipt(edge: .dUp, targetPID: 4242, targetStartToken: 77,
                timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
        }) else { return false }
    Thread.detachNewThread {
        let accepted = posting.authorizeDown(.dDown, post: {
            postEntered.signal(); allowPostReturn.wait(); return postingStart
        })
        postResult.set(accepted ? 0 : 1); postReturned.signal()
    }
    guard postEntered.wait(timeout: .now() + 0.2) == .success else { allowPostReturn.signal(); return false }
    let cleanupBegan = DispatchTime.now().uptimeNanoseconds
    let revokedPosting = posting.claimAll().isEmpty
    posting.freezeForClose(deadline: postingStart + 3_000_000_000)
    let unknown = posting.releaseEvidence()
    let promptlyUnknown = DispatchTime.now().uptimeNanoseconds - cleanupBegan < 200_000_000 &&
        revokedPosting && posting.hasUnresolvedPosting && unknown.count == 1 &&
        unknown[0]["released"] is NSNull && unknown[0]["attempted_ns"] is NSNull &&
        upReturned.wait(timeout: .now()) == .timedOut
    allowPostReturn.signal()
    guard postReturned.wait(timeout: .now() + 0.5) == .success,
          upReturned.wait(timeout: .now() + 0.5) == .success,
          posting.release(.dDown) != nil, postResult.get() == 1, promptlyUnknown,
          upReturned.wait(timeout: .now()) == .timedOut,
          posting.releaseEvidence()[0]["released"] is NSNull else { return false }

    let blockedRelease = OwnedKeyReleaseObligations()
    let releaseEntered = DispatchSemaphore(value: 0), allowReleaseReturn = DispatchSemaphore(value: 0)
    let blockedUpReturned = DispatchSemaphore(value: 0)
    let releaseStart = DispatchTime.now().uptimeNanoseconds
    guard blockedRelease.arm(.dDown, window: window, workDeadline: releaseStart + 2_000_000_000,
        expectedPID: 4242, expectedStartToken: 77, sessionDeadline: releaseStart + 3_000_000_000,
        intendedHold: 500_000_000, release: {
            releaseEntered.signal(); allowReleaseReturn.wait()
            blockedUpReturned.signal()
            return EventReceipt(edge: .dUp, targetPID: 4242, targetStartToken: 77,
                timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
        }) else { return false }
    guard blockedRelease.authorizeDown(.dDown, post: { releaseStart }) else { return false }
    _ = blockedRelease.claimAll()
    guard releaseEntered.wait(timeout: .now() + 0.2) == .success else { allowReleaseReturn.signal(); return false }
    let releaseCleanupStart = DispatchTime.now().uptimeNanoseconds
    blockedRelease.freezeForClose(deadline: releaseStart + 3_000_000_000)
    let releaseStayedUnknown = DispatchTime.now().uptimeNanoseconds - releaseCleanupStart < 250_000_000 &&
        blockedRelease.hasUnresolvedPosting && blockedRelease.releaseEvidence().first?["released"] is NSNull
    allowReleaseReturn.signal()
    guard blockedUpReturned.wait(timeout: .now() + 0.5) == .success,
          blockedRelease.release(.dDown) != nil, releaseStayedUnknown,
          blockedRelease.releaseEvidence().first?["released"] is NSNull,
          blockedUpReturned.wait(timeout: .now()) == .timedOut else { return false }

    let gate = MainOperationGate()
    let validationEntered = DispatchSemaphore(value: 0), allowValidation = DispatchSemaphore(value: 0)
    let validationReturned = DispatchSemaphore(value: 0), operationResult = ExitCodeBox()
    Thread.detachNewThread {
        if gate.permits(deadline: DispatchTime.now().uptimeNanoseconds + 1_000_000_000, validate: {
            validationEntered.signal(); allowValidation.wait(); return true
        }), gate.begin() { operationResult.set(0) }
        validationReturned.signal()
    }
    guard validationEntered.wait(timeout: .now() + 0.2) == .success else { allowValidation.signal(); return false }
    let cancellationBegan = DispatchTime.now().uptimeNanoseconds
    gate.cancel()
    let cancellationPrompt = DispatchTime.now().uptimeNanoseconds - cancellationBegan < 100_000_000
    allowValidation.signal()
    guard validationReturned.wait(timeout: .now() + 0.5) == .success,
          cancellationPrompt, operationResult.get() == 1 else { return false }

    let child = SessionChildFacts(pid: 4242, uid: getuid(), startToken: 77,
        executablePath: "/synthetic/child", launchedAtNanos: now,
        sessionDeadlineNanos: now + 1_000_000_000, opaque: "owned-test-child")
    var closeCalls = 0
    var finishCalls = 0
    let adapters = makePrivateOwnedLifecycleAdapters(diagnostics: nil, identity: { _ in false },
        now: { DispatchTime.now().uptimeNanoseconds }, normalQuit: { _ in closeCalls += 1 },
        finishProcess: { _ in finishCalls += 1; return unresolved })
    do { try adapters.quit(child); return false } catch { }
    let terminal = adapters.finish(child)
    let directCleanup = makePrivateOwnedLifecycleAdapters(diagnostics: nil, identity: { _ in false },
        now: { DispatchTime.now().uptimeNanoseconds }, cleanupIdentity: { _ in true },
        normalQuit: { _ in closeCalls += 1 }, finishProcess: { _ in unresolved })
    // The content/bundle validator used by normal work is intentionally false;
    // safety cleanup must depend only on retained direct process identity.
    guard directCleanup.cleanupOwns(child) else { return false }
    return closeCalls == 0 && finishCalls == 1 && !terminal.cleanupConfirmed &&
        terminal.terminationReason == "unknown"
}

func offlineBlockedNormalCloseObservationContract() -> Bool {
    let began = DispatchTime.now().uptimeNanoseconds
    let child = SessionChildFacts(pid: 4242, uid: getuid(), startToken: 77,
        executablePath: "/synthetic/child", launchedAtNanos: began,
        sessionDeadlineNanos: began + 200_000_000, opaque: "owned-test-child")
    let unknown = ChildTerminal(pid: 4242, startToken: 77, executablePath: "/synthetic/child",
        terminationReason: "unknown", terminationStatus: nil, timedOut: true, cleanupConfirmed: false)
    let closeEntered = DispatchSemaphore(value: 0), allowClose = DispatchSemaphore(value: 0)
    let closeBodyReturned = DispatchSemaphore(value: 0), terminalObserved = DispatchSemaphore(value: 0)
    let requestReturned = DispatchSemaphore(value: 0), result = ExitCodeBox()
    let observations = OwnedLifecycleObservations()
    let environment = SessionEnvironment(launch: { throw HarnessError.receipt }, soleOwned: { _ in false },
        selectWindow: { _ in throw HarnessError.receipt }, capture: { _, _, _ in throw HarnessError.receipt },
        keyDown: { _, _, _, _ in throw HarnessError.receipt }, keyUp: { _, _, _ in throw HarnessError.receipt },
        delay: { _ in throw HarnessError.receipt }, stillOwns: { _ in true }, cleanupOwns: { _ in true },
        quit: { _ in closeEntered.signal(); allowClose.wait(); closeBodyReturned.signal() },
        finish: { _ in terminalObserved.signal(); return unknown }, traceHealthy: { true },
        now: { DispatchTime.now().uptimeNanoseconds }, configSHA256: "", appSHA256: "",
        moduleSHA256: "", fixtureSHA256: "")
    let guardValue = OwnedLifecycleDeadlineGuard(deadline: began + 1_000_000_000) { trigger in
        observations.begin(DispatchTime.now().uptimeNanoseconds); observations.setTrigger(trigger)
        return observeOwnedClose(child, environment: environment, observations: observations)
    }
    guardValue.arm()
    Thread.detachNewThread {
        let terminal = guardValue.requestCleanup(trigger: "work-complete")
        result.set(terminal?.terminationReason == "unknown" && terminal?.cleanupConfirmed == false ? 0 : 1)
        requestReturned.signal()
    }
    let observedWhileCloseBlocked = closeEntered.wait(timeout: .now() + 0.1) == .success &&
        terminalObserved.wait(timeout: .now() + 0.1) == .success &&
        closeBodyReturned.wait(timeout: .now()) == .timedOut
    let returnedUnknown = requestReturned.wait(timeout: .now() + 0.5) == .success &&
        result.get() == 0 && observations.snapshot().3 == nil && guardValue.cleanupCompleted
    allowClose.signal()
    guard closeBodyReturned.wait(timeout: .now() + 0.5) == .success else { return false }
    // A late close return is not promoted into the frozen lifecycle evidence.
    return observedWhileCloseBlocked && returnedUnknown && observations.snapshot().3 == nil
}

func offlineBlockedLifecycleCleanupContract(root: URL, blockPublication: Bool = false) async -> Bool {
    guard offlineOwnedLifecycleRefusalAndIdempotencyContract() else { return false }
    final class HeldWriter {
        private let condition = NSCondition()
        private let stage: String
        private let phase: String
        private let occurrence: Int
        private let blockPublication: Bool
        private var matches = 0
        private var blocked = false
        private var released = false
        init(stage: String, phase: String, occurrence: Int = 1, blockPublication: Bool) {
            self.stage = stage; self.phase = phase; self.occurrence = occurrence
            self.blockPublication = blockPublication
        }
        private func hold(_ record: JSON) {
            condition.lock()
            if record["stage"] as? String == stage && record["phase"] as? String == phase {
                matches += 1
                if matches == occurrence {
                    blocked = true; condition.broadcast()
                    while !released { condition.wait() }
                }
            }
            condition.unlock()
        }
        func write(_ record: JSON, _ path: URL) throws {
            if !blockPublication { hold(record) }
            try writeExclusive(record, path.path)
        }
        func publish(_ record: JSON, _ path: URL) throws {
            if blockPublication { hold(record) }
        }
        func release() { condition.lock(); released = true; condition.broadcast(); condition.unlock() }
        var didBlock: Bool { condition.lock(); defer { condition.unlock() }; return blocked }
    }
    final class Counts {
        private let lock = NSLock(); private var values: [String: Int] = [:]
        func bump(_ key: String) -> Int { lock.lock(); defer { lock.unlock() }; values[key, default: 0] += 1; return values[key, default: 0] }
        func get(_ key: String) -> Int { lock.lock(); defer { lock.unlock() }; return values[key, default: 0] }
    }
    func makeFacts() -> SessionChildFacts {
        let now = DispatchTime.now().uptimeNanoseconds
        return SessionChildFacts(pid: 4242, uid: getuid(), startToken: 77, executablePath: "/synthetic/child",
            launchedAtNanos: now, sessionDeadlineNanos: now + 10_000_000_000, opaque: "owned-test-child",
            workDeadlineNanos: now + 300_000_000)
    }
    func terminal() -> ChildTerminal {
        ChildTerminal(pid: 4242, startToken: 77, executablePath: "/synthetic/child",
            terminationReason: "exit", terminationStatus: 0, timedOut: false, cleanupConfirmed: true)
    }
    func waitForWriterDrain(_ diagnostics: PrivateStageDiagnostics) async -> Bool {
        for _ in 0..<250 {
            if diagnostics.isQuiescent() { return true }
            try? await Task.sleep(nanoseconds: 2_000_000)
        }
        return diagnostics.isQuiescent()
    }

    // Block the first post-launch ownership trace. The session must reach its
    // own deadline, then execute identity-checked quit and finish without the
    // diagnostic writer being released.
    let firstRoot = root.appendingPathComponent(blockPublication ? "blocked-first-publication" : "blocked-first-owner", isDirectory: true)
    do { try FileManager.default.createDirectory(at: firstRoot, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]) } catch { return false }
    let firstWriter = HeldWriter(stage: "ownership-validation", phase: "entered", blockPublication: blockPublication)
    defer { firstWriter.release() }
    let firstDiagnostics = PrivateStageDiagnostics(root: firstRoot, sequence: 6, writer: firstWriter.write, beforePublish: firstWriter.publish)
    let firstCounts = Counts(); let firstFacts = makeFacts()
    let firstLifecycle = makePrivateOwnedLifecycleAdapters(diagnostics: firstDiagnostics,
        identity: { _ in true }, now: { DispatchTime.now().uptimeNanoseconds },
        normalQuit: { _ in firstCounts.bump("quit") }, finishProcess: { _ in firstCounts.bump("finish"); return terminal() })
    let firstEnvironment = SessionEnvironment(
        launch: { (firstFacts, 1) }, soleOwned: { _ in true },
        selectWindow: { child in
            try firstDiagnostics.record(stage: .windowSelection, phase: .entered)
            let boundary = try NativeChildAdapters.nativeCallBoundary(firstDiagnostics, operation: .shareableContent)
            _ = try await boundedNativeCall(deadline: DispatchTime.now().uptimeNanoseconds + 120_000_000,
                boundary: boundary) { done in firstCounts.bump("native"); done(.success(())) } as Void
            try firstDiagnostics.record(stage: .windowSelection, phase: .returned)
            return SessionWindowFacts(id: 77, opaque: "window")
        }, capture: { _, _, _ in firstCounts.bump("capture"); throw HarnessError.receipt },
        keyDown: { _, _, edge, authorize in
            guard authorize({ firstCounts.bump("down"); return DispatchTime.now().uptimeNanoseconds }) else {
                throw HarnessError.deadline
            }
            return EventReceipt(edge: edge, targetPID: 4242, targetStartToken: 77,
                timestampNanos: DispatchTime.now().uptimeNanoseconds, released: false)
        },
        keyUp: { _, _, edge in firstCounts.bump("up"); return EventReceipt(edge: edge, targetPID: 4242,
            targetStartToken: 77, timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true) },
        delay: { _ in }, stillOwns: firstLifecycle.stillOwns, cleanupOwns: firstLifecycle.cleanupOwns,
        quit: firstLifecycle.quit, finish: firstLifecycle.finish, traceHealthy: firstLifecycle.traceHealthy,
        now: { DispatchTime.now().uptimeNanoseconds }, configSHA256: String(repeating: "a", count: 64),
        appSHA256: String(repeating: "b", count: 64), moduleSHA256: String(repeating: "c", count: 64),
        fixtureSHA256: String(repeating: "d", count: 64))
    let firstResult: NativeSessionResult
    do { firstResult = try await runSharedSession(1, environment: firstEnvironment, policy: .privateOwnedChild) }
    catch { firstDiagnostics.seal(); firstWriter.release(); return false }
    firstDiagnostics.seal()
    guard let firstBeforeRelease = try? firstDiagnostics.sealedSnapshotData() else { return false }
    do { try firstDiagnostics.writeSealedIndex() } catch { return false }
    let firstIndexPath = firstRoot.appendingPathComponent("session-6-native-boundary-index.json")
    guard let firstIndexBytes = try? readPrivate(firstIndexPath.path) else { return false }
    let firstCleanedWhileBlocked = !firstResult.passed && firstWriter.didBlock && firstCounts.get("quit") == 1 &&
        firstCounts.get("finish") == 1 && firstCounts.get("native") == 0 && firstCounts.get("down") == 0
    firstWriter.release()
    guard firstCleanedWhileBlocked, await waitForWriterDrain(firstDiagnostics) else { return false }
    guard firstBeforeRelease == (try? firstDiagnostics.sealedSnapshotData()),
          firstIndexBytes == (try? readPrivate(firstIndexPath.path)),
          (try? firstDiagnostics.readAcceptedRecords().count) == 0 else { return false }

    // Let one Enter key finish its normal release, then block the second
    // screenshot trace. Cleanup and finish must still complete before release.
    let keyRoot = root.appendingPathComponent(blockPublication ? "blocked-publication-after-key" : "blocked-after-key", isDirectory: true)
    do { try FileManager.default.createDirectory(at: keyRoot, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]) } catch { return false }
    let keyWriter = HeldWriter(stage: "screenshot-image", phase: "start-entered", occurrence: 2, blockPublication: blockPublication)
    defer { keyWriter.release() }
    let keyDiagnostics = PrivateStageDiagnostics(root: keyRoot, sequence: 7, writer: keyWriter.write, beforePublish: keyWriter.publish)
    let keyCounts = Counts(); let keyFacts = makeFacts()
    let keyLifecycle = makePrivateOwnedLifecycleAdapters(diagnostics: keyDiagnostics,
        identity: { _ in true }, now: { DispatchTime.now().uptimeNanoseconds },
        normalQuit: { _ in keyCounts.bump("quit") }, finishProcess: { _ in keyCounts.bump("finish"); return terminal() })
    let keyEnvironment = SessionEnvironment(
        launch: { (keyFacts, 1) }, soleOwned: { _ in true },
        selectWindow: { _ in
            let boundary = try NativeChildAdapters.nativeCallBoundary(keyDiagnostics, operation: .shareableContent)
            _ = try await boundedNativeCall(deadline: DispatchTime.now().uptimeNanoseconds + 1_000_000_000,
                boundary: boundary) { done in keyCounts.bump("native"); done(.success(())) } as Void
            return SessionWindowFacts(id: 77, opaque: "window")
        },
        capture: { child, window, _ in
            let captureIndex = keyCounts.bump("capture")
            let boundary = try NativeChildAdapters.nativeCallBoundary(keyDiagnostics, operation: .screenshotImage)
            _ = try await boundedNativeCall(deadline: DispatchTime.now().uptimeNanoseconds + 150_000_000,
                boundary: boundary) { done in keyCounts.bump("native"); done(.success(())) } as Void
            return SessionFrameFacts(digest: String(repeating: "e", count: 64),
                timestampNanos: DispatchTime.now().uptimeNanoseconds, windowID: 77,
                ownerPID: child.pid, ownerStartToken: child.startToken, onScreen: true,
                sameRetainedWindow: true, titleWhitePixels: captureIndex == 1 ? 400 : 0, markerCenter: 0.1)
        },
        keyDown: { child, _, edge, authorize in
            try await NativeChildAdapters.withTraceBarrier(diagnostics: keyDiagnostics,
                deadline: child.sessionDeadlineNanos, identity: { true }) {
                    guard authorize({ keyCounts.bump("down"); return DispatchTime.now().uptimeNanoseconds }) else {
                        throw HarnessError.deadline
                    }
                    return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                        timestampNanos: DispatchTime.now().uptimeNanoseconds, released: false)
                }
        },
        keyUp: { child, _, edge in
            keyCounts.bump("up")
            return EventReceipt(edge: edge, targetPID: child.pid, targetStartToken: child.startToken,
                timestampNanos: DispatchTime.now().uptimeNanoseconds, released: true)
        },
        delay: { nanos in try await Task.sleep(nanoseconds: min(nanos, 10_000_000)) },
        stillOwns: keyLifecycle.stillOwns, cleanupOwns: keyLifecycle.cleanupOwns,
        quit: keyLifecycle.quit, finish: keyLifecycle.finish, traceHealthy: keyLifecycle.traceHealthy,
        now: { DispatchTime.now().uptimeNanoseconds }, configSHA256: String(repeating: "a", count: 64),
        appSHA256: String(repeating: "b", count: 64), moduleSHA256: String(repeating: "c", count: 64),
        fixtureSHA256: String(repeating: "d", count: 64))
    let keyResult: NativeSessionResult
    do { keyResult = try await runSharedSession(1, environment: keyEnvironment, policy: .privateOwnedChild) }
    catch { keyDiagnostics.seal(); keyWriter.release(); return false }
    keyDiagnostics.seal()
    guard let keyBeforeRelease = try? keyDiagnostics.sealedSnapshotData() else { return false }
    do { try keyDiagnostics.writeSealedIndex() } catch { return false }
    let keyIndexPath = keyRoot.appendingPathComponent("session-7-native-boundary-index.json")
    guard let keyIndexBytes = try? readPrivate(keyIndexPath.path) else { return false }
    var keyUpObserved = false
    for _ in 0..<100 {
        if keyCounts.get("up") == 1 { keyUpObserved = true; break }
        try? await Task.sleep(nanoseconds: 2_000_000)
    }
    let keyCleanedWhileBlocked = !keyResult.passed && keyWriter.didBlock && keyCounts.get("down") == 1 &&
        keyUpObserved &&
        keyCounts.get("up") == 1 && keyCounts.get("quit") == 1 && keyCounts.get("finish") == 1 && keyCounts.get("native") == 2
    keyWriter.release()
    guard keyCleanedWhileBlocked, await waitForWriterDrain(keyDiagnostics) else { return false }
    guard keyBeforeRelease == (try? keyDiagnostics.sealedSnapshotData()),
          keyIndexBytes == (try? readPrivate(keyIndexPath.path)),
          (try? keyDiagnostics.readAcceptedRecords().count) != nil else { return false }
    if blockPublication { return true }
    return await offlineBlockedLifecycleCleanupContract(root: root, blockPublication: true)
}

@available(macOS 13.0, *)
struct NativeChildController {
    static let pinnedApp = "ed90b54434a2899de0ddbfed59f335255fb462c8691bd970a1a761ebb5656d65"
    static let pinnedModule = "5cb9ed77f0e4a6847027ae840963d547842b7dd9509d98d7485444827869213d"
    static let pinnedROM = "7bdffe43fc1b6e4ac623e16298e3bd0a775de6cb4db2758695dbef0e200f4adb"
    static func requireTime(_ child: OwnedChild, reserveNanos: UInt64 = 2_000_000_000) throws {
        let now = DispatchTime.now().uptimeNanoseconds
        guard child.sessionDeadlineNanos > now, child.sessionDeadlineNanos - now > reserveNanos else {
            throw HarnessError.deadline
        }
    }
    static func capture(_ child: OwnedChild, window: RetainedNativeWindow, root: URL, name: String,
                        sequence: Int, diagnostics: PrivateStageDiagnostics?) async throws -> NativeCaptureResult {
        try await NativeChildAdapters.validate(window, for: child, root: root, sequence: sequence,
                                               diagnostics: diagnostics)
        guard DispatchTime.now().uptimeNanoseconds < child.workDeadlineNanos else { throw HarnessError.deadline }
        let image = try await NativeChildAdapters.capture(window, deadline: child.workDeadlineNanos,
            root: root, sequence: sequence, diagnostics: diagnostics,
            identity: { child.stillOwnsProcess(validateBindings: false) })
        let bytes = try NativeChildAdapters.png(image, diagnostics: diagnostics)
        guard DispatchTime.now().uptimeNanoseconds < child.workDeadlineNanos else { throw HarnessError.deadline }
        try NativeChildAdapters.savePrivate(bytes, to: root.appendingPathComponent(name))
        try diagnostics?.record(stage: .ownershipValidation, phase: .entered)
        let owner: pid_t? = window.ownerPID
        let processOwned = NativeChildAdapters.ownsWithTrace(child, diagnostics: diagnostics)
        let ownerStart = owner.flatMap(processStartIdentity)
        let identityValid = owner == child.pid && processOwned && ownerStart == child.startToken
        try diagnostics?.record(stage: .ownershipValidation, phase: .returned)
        guard identityValid, let owner, let ownerStart else {
            throw HarnessError.processIdentity
        }
        return NativeCaptureResult(image: image, digest: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
                                   timestampNanos: DispatchTime.now().uptimeNanoseconds, windowID: window.windowID,
                                   ownerPID: owner, ownerStartToken: ownerStart, onScreen: window.isOnScreen,
                                   sameRetainedWindow: window.windowID > 0)
    }

    static func session(_ sequence: Int, spec: ChildLaunchSpec, authorization: ReviewedRouteAuthorization,
                        root: URL, claimURL: URL, successorBatchID: String? = nil,
                        policy: SessionAdmissionPolicy = .legacyGlobalAdmission,
                        privateRouteClaim: Bool = false,
                        injectedEnvironment: SessionEnvironment? = nil) async throws -> NativeSessionResult {
        let diagnostics: PrivateStageDiagnostics?
        if case .privateOwnedChild = policy {
            let diagnosticRoot = root.appendingPathComponent("native-diagnostics", isDirectory: true)
            diagnostics = PrivateStageDiagnostics(root: diagnosticRoot, sequence: sequence,
                synthetic: injectedEnvironment != nil)
        } else { diagnostics = nil }
        defer { diagnostics?.seal() }
        let dispatchRequestSHA: String
        if case .privateOwnedChild = policy {
            let dispatchRequestURL = root.appendingPathComponent("request-\(sequence).json")
            let dispatchRequestRaw: Data
            if let current = try? readPrivate(dispatchRequestURL.path) { dispatchRequestRaw = current }
            else { dispatchRequestRaw = try readPrivate(root.appendingPathComponent("request.json").path) }
            dispatchRequestSHA = SHA256.hash(data: dispatchRequestRaw).map { String(format: "%02x", $0) }.joined()
        } else { dispatchRequestSHA = String(repeating: "0", count: 64) }
        let dispatchControllerSHA = Bundle.main.executableURL.flatMap(fileSHA256) ?? String(repeating: "0", count: 64)
        let dispatchSourceSHA = authorization.fields["source_sha256"] ?? String(repeating: "0", count: 64)
        let dispatchCallback: ((String, SessionChildFacts?, SessionWindowFacts?) throws -> Void)?
        if case .privateOwnedChild = policy {
            dispatchCallback = makeCleanupDispatchCallback(root: root, sequence: sequence,
                requestSHA256: dispatchRequestSHA, sourceSHA256: dispatchSourceSHA,
                controllerSHA256: dispatchControllerSHA, diagnostics: diagnostics)
        } else { dispatchCallback = nil }
        let processBoundary = FoundationChildProcess()
        let lifecycle = makePrivateOwnedLifecycleAdapters(diagnostics: diagnostics,
            identity: { facts in (facts.opaque as! OwnedChild).stillOwnsProcess() },
            now: { DispatchTime.now().uptimeNanoseconds },
            cleanupIdentity: { facts in (facts.opaque as! OwnedChild).stillOwnsProcess(validateBindings: false) },
            normalQuit: { facts in
                let child = facts.opaque as! OwnedChild
                try runMainThreadBounded(deadline: facts.sessionDeadlineNanos, validate: {
                    DispatchTime.now().uptimeNanoseconds < facts.sessionDeadlineNanos &&
                    child.stillOwnsProcess(validateBindings: false) && processStartIdentity(child.pid) == child.startToken &&
                    child.uid == getuid() && child.executablePath == child.process.executableURL?.path
                }) {
                    guard DispatchTime.now().uptimeNanoseconds < facts.sessionDeadlineNanos,
                          child.stillOwnsProcess(validateBindings: false), processStartIdentity(child.pid) == child.startToken else {
                        throw HarnessError.processIdentity
                    }
                    guard let app = NSRunningApplication(processIdentifier: child.pid) else { throw HarnessError.processIdentity }
                    guard DispatchTime.now().uptimeNanoseconds < facts.sessionDeadlineNanos,
                          !app.isTerminated, processStartIdentity(child.pid) == child.startToken,
                          child.stillOwnsProcess(validateBindings: false) else { throw HarnessError.processIdentity }
                    _ = app.terminate()
                }
            },
            finishProcess: { facts in
                processBoundary.finish(facts.opaque as! OwnedChild, allowTermination: {
                    if case .privateOwnedChild = policy { return false }
                    return true
                }())
            })
        var env = injectedEnvironment ?? SessionEnvironment(
            launch: {
                let claimNumber: Int
                do {
                    if privateRouteClaim, let successorBatchID {
                        claimNumber = try NativeChildAdapters.consumePrivateRouteClaim(claimURL, sequence: sequence,
                                                                                       batchID: successorBatchID)
                    } else if let successorBatchID {
                        claimNumber = try NativeChildAdapters.consumeSuccessorClaim(claimURL, sequence: sequence, batchID: successorBatchID)
                    } else { claimNumber = try NativeChildAdapters.consumeClaim(claimURL) }
                } catch {
                    let primary = ReceiptWriteFailure(operation: .claimObservation, code: "claim_unavailable", errnoValue: nil, output: .unknown)
                    throw StageReceiptFailure(completed: "session_started", failed: "claim_observed", claim: "unknown", launch: "not_invoked", ownership: "unknown", terminal: "unknown", cleanup: "not_needed", primary: primary)
                }
                let child = try runAfterClaim(sequence: sequence, claimNumber: claimNumber) {
                    try processBoundary.launch(spec: spec, authorization: authorization, root: root, sequence: sequence,
                                               claimNumber: claimNumber, policy: policy)
                }
                let requestURL = root.appendingPathComponent("request-\(sequence).json")
                let deadlineReportURL = root.appendingPathComponent("session-\(sequence)-lifecycle-deadline.json")
                return (SessionChildFacts(pid: child.pid, uid: child.uid, startToken: child.startToken,
                    executablePath: child.executablePath, launchedAtNanos: child.launchedAtNanos,
                    sessionDeadlineNanos: child.sessionDeadlineNanos, opaque: child,
                    workDeadlineNanos: child.workDeadlineNanos,
                    requestSHA256: fileSHA256(requestURL), sourceSHA256: authorization.fields["source_sha256"],
                    synthetic: false, deadlineReportWriter: { report in
                        try writeExclusive(report, deadlineReportURL.path)
                    }), claimNumber)
            },
            soleOwned: { facts in
                if case .privateOwnedChild = policy {
                    return NativeChildAdapters.ownsWithTrace(facts.opaque as! OwnedChild, diagnostics: diagnostics)
                }
                return NativeChildAdapters.ownedChildIsSoleMatch(facts.opaque as! OwnedChild, executablePath: spec.executable.path)
            },
            selectWindow: { facts in
                let child = facts.opaque as! OwnedChild
                try diagnostics?.record(stage: .windowSelection, phase: .entered)
                let window = try await NativeChildAdapters.waitForWindow(child, root: root,
                    sequence: sequence, diagnostics: diagnostics)
                try diagnostics?.record(stage: .windowSelection, phase: .returned)
                return SessionWindowFacts(id: window.windowID, opaque: window)
            },
            capture: { facts, windowFacts, name in
                let child = facts.opaque as! OwnedChild; let window = windowFacts.opaque as! RetainedNativeWindow
                let capture = try await capture(child, window: window, root: root, name: name,
                                                sequence: sequence, diagnostics: diagnostics)
                return SessionFrameFacts(digest: capture.digest, timestampNanos: capture.timestampNanos,
                    windowID: capture.windowID, ownerPID: capture.ownerPID, ownerStartToken: capture.ownerStartToken,
                    onScreen: capture.onScreen, sameRetainedWindow: capture.sameRetainedWindow,
                    titleWhitePixels: NativeChildAdapters.whiteTitlePixels(capture.image, diagnostics: diagnostics),
                    markerCenter: NativeChildAdapters.greenMarkerCenter(capture.image, diagnostics: diagnostics).map { $0 / Double(capture.image.width) })
            },
            keyDown: { facts, windowFacts, edge, authorize in
                let child = facts.opaque as! OwnedChild; let window = windowFacts.opaque as! RetainedNativeWindow
                return try await NativeChildAdapters.key(edge == .enterDown ? 36 : 2, down: true,
                    child: child, window: window, edge: edge, root: root, sequence: sequence,
                    diagnostics: diagnostics, authorizeDown: authorize)
            },
            keyUp: { facts, windowFacts, edge in
                let child = facts.opaque as! OwnedChild; let window = windowFacts.opaque as! RetainedNativeWindow
                return try NativeChildAdapters.releaseKey(edge == .enterUp ? 36 : 2, child: child, window: window, edge: edge)
            },
            delay: { nanos in try await Task.sleep(nanoseconds: nanos) },
            stillOwns: lifecycle.stillOwns,
            cleanupOwns: lifecycle.cleanupOwns,
            quit: lifecycle.quit,
            finish: lifecycle.finish,
            traceHealthy: lifecycle.traceHealthy,
            now: { DispatchTime.now().uptimeNanoseconds },
            configSHA256: fileSHA256(spec.config) ?? "", appSHA256: pinnedApp,
            moduleSHA256: pinnedModule, fixtureSHA256: pinnedROM,
            cleanupDispatch: dispatchCallback)
        if case .privateOwnedChild = policy { env.cleanupDispatch = dispatchCallback }
        var result = try await runSharedSession(sequence, environment: env, policy: policy)
        if let diagnostics {
            let disposition = result.privateFacts["deadline_disposition"] as? JSON
            let flushDeadline = strictJSONInteger(disposition?["session_deadline_ns"])
                .flatMap { $0 > 0 ? UInt64($0) : nil } ?? DispatchTime.now().uptimeNanoseconds
            if !(await diagnostics.waitUntilFlushedAsync(deadline: flushDeadline)) {
                var privateFacts = result.privateFacts
                if privateFacts["failure"] is NSNull || privateFacts["failure"] == nil {
                    privateFacts["failure"] = "diagnostics-incomplete"
                }
                result = NativeSessionResult(publicFacts: result.publicFacts, privateFacts: privateFacts, passed: false)
            }
        }
        diagnostics?.seal()
        // The owned lifecycle has ended. Persist only the frozen allowlist;
        // unaccepted blobs are never discovered by scanning the directory.
        try? diagnostics?.writeSealedIndex()
        var returnedResult = result
        if case .privateOwnedChild = policy, let diagnostics {
            let reportURL = root.appendingPathComponent("session-\(sequence)-lifecycle-deadline.json")
            let indexURL = root.appendingPathComponent("native-diagnostics/session-\(sequence)-native-boundary-index.json")
            if let indexSHA = fileSHA256(indexURL), let reportRaw = try? readPrivate(reportURL.path),
               var report = try? JSONSerialization.jsonObject(with: reportRaw) as? JSON,
               report["schema"] as? String == "private-owned-lifecycle-deadline.v1" {
                report["trace_index_sha256"] = indexSHA
                var privateFacts = result.privateFacts
                privateFacts["deadline_disposition"] = report
                do {
                    try NativeChildAdapters.atomicPrivateJSON(report, at: reportURL)
                    returnedResult = NativeSessionResult(publicFacts: result.publicFacts,
                        privateFacts: privateFacts, passed: result.passed)
                } catch { /* The retained report remains incomplete and acceptance-ineligible. */ }
            }
        }
        if case .privateOwnedChild = policy {
            return projectPrivateRouteSession(returnedResult, authorization: authorization)
        }
        return result
    }

}

@available(macOS 13.0, *)
func nativeOnce(requestPath: String, receiptPath: String) async -> Int32 {
    if privateCaptureDispatchHeld() {
        let heldReceipt: JSON = ["schema": "child-native-receipt.v1", "outcome": "no-go",
            "blocker": "capture-dispatch-held", "sessions": [], "private_sessions": [],
            "native_preflight": NSNull(), "activity": ["native_calls": 0, "controller_invocations": 0,
            "launches": 0, "launch_attempts": 0, "key_events": 0, "captures": 0,
            "permission_queries": 0, "app_identity_queries": 0], "acceptance_eligible": false,
            "focus": "unknown", "settings_proof": "unknown", "proof_strategy": "controlled-config-observed-behavior"]
        do { try writeExclusive(heldReceipt, receiptPath); return 0 }
        catch { return 1 }
    }
    var receipt: JSON = ["schema": "child-native-receipt.v1", "outcome": "no-go",
                         "blocker": "invalid-request", "sessions": [],
                         "private_sessions": [], "native_preflight": NSNull(),
                         "activity": ["native_calls": 1, "controller_invocations": 1, "launches": 0,
                                      "launch_attempts": 0, "key_events": 0, "captures": 0,
                                      "permission_queries": 0, "app_identity_queries": 0],
                         "acceptance_eligible": false, "focus": "unknown", "settings_proof": "unknown",
                         "proof_strategy": "controlled-config-observed-behavior"]
    do {
        let requestRaw = try readPrivate(requestPath)
        guard let request = try JSONSerialization.jsonObject(with: requestRaw) as? JSON,
              Set(request.keys) == Set(["schema", "private_root", "claim", "config", "app", "module", "fixture",
                                        "decision", "expected", "decision_sha256", "source_sha256", "review_sha256", "readiness_sha256"]),
              request["schema"] as? String == "child-native-request.v1",
              let rootPath = request["private_root"] as? String,
              let claimPath = request["claim"] as? String,
              let configPath = request["config"] as? String,
              let appPath = request["app"] as? String,
              let modulePath = request["module"] as? String,
              let fixturePath = request["fixture"] as? String,
              let decision = request["decision"] as? JSON,
              let expected = request["expected"] as? [String: String],
              expected.count == 6,
              Set(expected.keys) == Set(["app_sha256", "module_sha256", "fixture_sha256", "config_sha256", "source_sha256", "review_sha256"]),
              (request["source_sha256"] as? String) == expected["source_sha256"],
              (request["review_sha256"] as? String) == expected["review_sha256"],
              (request["decision_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              (request["readiness_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw HarnessError.unsafeRequest
        }
        let auth = try ReviewedRouteAuthorization.validate(decision: decision, expected: expected)
        let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
        let tempRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true).standardizedFileURL
        let allowanceRoot = tempRoot.appendingPathComponent("genewhip-phase9-pid-v1-\(getuid())", isDirectory: true)
        let expectedRunRoot = allowanceRoot.appendingPathComponent("plan19-run", isDirectory: true)
        guard root.path == expectedRunRoot.path,
              requestPath == root.appendingPathComponent("request.json").path,
              receiptPath == root.appendingPathComponent("controller-receipt.json").path,
              claimPath == allowanceRoot.appendingPathComponent("claim.json").path,
              configPath == root.appendingPathComponent("retroarch.cfg").path,
              appPath == "/Applications/RetroArch.app/Contents/MacOS/RetroArch",
              modulePath.hasSuffix("/build/phase9-regression/genewhip_libretro.dylib"),
              fixturePath.hasSuffix("/fixtures/independent-game-v2/game.bin") else { throw HarnessError.unsafeRequest }
        let appURL = URL(fileURLWithPath: appPath)
        let spec = ChildLaunchSpec(executable: appURL, config: URL(fileURLWithPath: configPath),
                                   module: URL(fileURLWithPath: modulePath), fixture: URL(fileURLWithPath: fixturePath))
        _ = try spec.arguments(projectRoot: URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true),
                               privateRoot: root, expectedConfigSHA256: expected["config_sha256"] ?? "")
        receipt["decision_sha256"] = request["decision_sha256"]
        receipt["source_sha256"] = expected["source_sha256"]
        receipt["review_sha256"] = expected["review_sha256"]
        receipt["readiness_sha256"] = request["readiness_sha256"]
        receipt["expected"] = expected

        // This is the only native preflight. It stays in the same invocation as
        // the conditional session sequence and never requests either permission.
        let access = NativeChildAdapters.permissionPreflight()
        receipt["activity"] = ["native_calls": 3, "controller_invocations": 1, "launches": 0, "launch_attempts": 0, "key_events": 0, "captures": 0,
                                "permission_queries": 2, "app_identity_queries": 0]
        receipt["native_preflight"] = ["post_events": access.postEvents, "screen_capture": access.screenCapture]
        guard access.postEvents, access.screenCapture else {
            receipt["blocker"] = "permission-unavailable"
            try writeExclusive(receipt, receiptPath)
            return 0
        }
        receipt["activity"] = ["native_calls": 4, "controller_invocations": 1, "launches": 0, "launch_attempts": 0, "key_events": 0, "captures": 0,
                                "permission_queries": 2, "app_identity_queries": 1]
        let admission = NativeChildAdapters.existingPinnedAppInstances(appURL)
        guard admission == .absent else {
            receipt["blocker"] = admission == .present || admission == .ambiguous ? "interfering-app-instance" : "process-status-incomplete"
            try writeExclusive(receipt, receiptPath)
            return 0
        }

        let sequenceOutcome = await runSessionSequence(sequences: 1...2, run: { sequence in
            try await NativeChildController.session(sequence, spec: spec, authorization: auth,
                root: root, claimURL: URL(fileURLWithPath: claimPath))
        }, shouldContinue: { $0.passed })
        let sessions = sequenceOutcome.values.map(\.publicFacts)
        let privateSessions = sequenceOutcome.values.map(\.privateFacts)
        var observedLaunchAttempts = 0
        var observedLaunches = 0
        var launchAttemptsKnown = true
        var launchesKnown = true
        observedLaunchAttempts = sequenceOutcome.values.count
        observedLaunches = sequenceOutcome.values.count
        if let sequence = sequenceOutcome.failedSequence, let failure = sequenceOutcome.failure {
            receipt["blocker"] = "session-incomplete"
            if let stageFailure = failure as? StageReceiptFailure {
                if stageFailure.launch == "invoked" || stageFailure.launch == "started" { observedLaunchAttempts += 1 }
                else if stageFailure.launch == "unknown" { launchAttemptsKnown = false }
                if stageFailure.launch == "started" { observedLaunches += 1 }
                else if stageFailure.launch == "invoked" || stageFailure.launch == "unknown" { launchesKnown = false }
                do {
                    try writeExclusive(stageFailureRecord(sequence: sequence, failure: stageFailure,
                        provenance: "native-diagnostic", synthetic: false),
                        root.appendingPathComponent("session-\(sequence)-stage-failure.json").path)
                } catch let reportFailure as ReceiptWriteFailure {
                    fputs("FAIL child-stage primary=\(stageFailure.primary.code) secondary=\(reportFailure.code) receipt=unavailable\n", stderr)
                } catch {
                    fputs("FAIL child-stage primary=\(stageFailure.primary.code) secondary=unknown receipt=unavailable\n", stderr)
                }
            } else {
                launchAttemptsKnown = false
                launchesKnown = false
            }
        }
        let eligible = sessions.count == 2 && sessions.allSatisfy { strictJSONInteger($0["normal_exit_status"]) == 0 } &&
            sessions.allSatisfy { $0["title_removed"] as? Bool == true && $0["released"] as? Bool == true }
        receipt["outcome"] = eligible ? "pass" : "no-go"
        receipt["acceptance_eligible"] = eligible
        receipt["blocker"] = eligible ? NSNull() : (receipt["blocker"] ?? "session-incomplete")
        receipt["sessions"] = sessions
        receipt["private_sessions"] = privateSessions
        receipt["activity"] = ["native_calls": 4, "controller_invocations": 1,
                               "launches": launchesKnown ? observedLaunches as Any : NSNull(),
                               "launch_attempts": launchAttemptsKnown ? observedLaunchAttempts as Any : NSNull(),
                               "key_events": privateSessions.reduce(0) { $0 + (($1["events"] as? [JSON])?.count ?? 0) },
                               "captures": privateSessions.reduce(0) { $0 + (($1["capture_sha256"] as? [String])?.count ?? 0) },
                               "permission_queries": 2, "app_identity_queries": 1]
        try writeExclusive(receipt, receiptPath)
        return 0
    } catch {
        receipt["outcome"] = "no-go"
        receipt["acceptance_eligible"] = false
        receipt["blocker"] = "invalid-or-incomplete-native-receipt"
        do { try writeExclusive(receipt, receiptPath) }
        catch let failure as ReceiptWriteFailure {
            fputs("FAIL controller-report:persist-failed operation=\(failure.operation.rawValue) error_code=\(failure.code)\n", stderr)
        }
        catch { fputs("FAIL controller-report:persist-failed error_code=unknown\n", stderr) }
        return 1
    }
}

@available(macOS 13.0, *)
func nativeRecoveryBatch(requestPath: String, receiptPath: String) async -> Int32 {
    let receiptURL = URL(fileURLWithPath: receiptPath)
    var receipt: JSON = ["schema": "recovery-native-session.v1", "outcome": "no-go",
                         "blocker": "invalid-request", "sessions": [], "private_sessions": [],
                         "acceptance_eligible": false, "synthetic": false,
                         "native_activity": ["launches": 0, "key_events": 0, "captures": 0], "stage_failure": NSNull()]
    do {
        let raw = try readPrivate(requestPath)
        guard let request = try JSONSerialization.jsonObject(with: raw) as? JSON,
              Set(request.keys) == Set(["schema", "batch_id", "sequence", "first_audit_sha256", "private_root", "config", "app", "module", "fixture",
                                        "claim_root", "decision", "expected", "decision_sha256", "source_sha256",
                                        "review_sha256", "readiness_sha256"]),
              request["schema"] as? String == "child-recovery-request.v1",
              let batchID = request["batch_id"] as? String,
              batchID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
              let sequence = strictJSONInteger(request["sequence"]), (1...2).contains(sequence),
              let rootPath = request["private_root"] as? String,
              let claimRootPath = request["claim_root"] as? String,
              let configPath = request["config"] as? String,
              let appPath = request["app"] as? String,
              let modulePath = request["module"] as? String,
              let fixturePath = request["fixture"] as? String,
              let decision = request["decision"] as? JSON,
              let expected = request["expected"] as? [String: String], expected.count == 6,
              Set(expected.keys) == Set(["app_sha256", "module_sha256", "fixture_sha256", "config_sha256", "source_sha256", "review_sha256"]),
              request["source_sha256"] as? String == expected["source_sha256"],
              request["review_sha256"] as? String == expected["review_sha256"],
              (request["decision_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              (request["readiness_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw HarnessError.unsafeRequest
        }
        let auth = try ReviewedRouteAuthorization.validateSuccessor(decision: decision, expected: expected)
        let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
        let claims = URL(fileURLWithPath: claimRootPath, isDirectory: true).standardizedFileURL
        let temp = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true).standardizedFileURL
        let expectedRoot = temp.appendingPathComponent("genewhip-phase9-recovery-\(batchID)", isDirectory: true)
        guard root == expectedRoot, claims == root.appendingPathComponent("claims", isDirectory: true),
              URL(fileURLWithPath: requestPath).standardizedFileURL == root.appendingPathComponent("request-\(sequence).json"),
              receiptURL.standardizedFileURL == root.appendingPathComponent("controller-receipt-\(sequence).json"),
              URL(fileURLWithPath: configPath).standardizedFileURL == root.appendingPathComponent("retroarch.cfg"),
              appPath == "/Applications/RetroArch.app/Contents/MacOS/RetroArch",
              modulePath.hasSuffix("/build/phase9-regression/genewhip_libretro.dylib"),
              fixturePath.hasSuffix("/fixtures/independent-game-v2/game.bin") else { throw HarnessError.unsafeRequest }
        let priorAuditValid: Bool
        if sequence == 1 {
            guard request["first_audit_sha256"] is NSNull else { throw HarnessError.authorization }
            priorAuditValid = false
        } else {
            guard let priorDigest = request["first_audit_sha256"] as? String,
                  priorSessionAuditAllows(sequence: sequence, auditValid: validPriorSessionAudit(root: root, batchID: batchID, priorDigest: priorDigest,
                    sourceSHA: expected["source_sha256"] ?? "", reviewSHA: expected["review_sha256"] ?? "",
                    readinessSHA: request["readiness_sha256"] as? String ?? "")) else { throw HarnessError.authorization }
            priorAuditValid = true
        }
        let appURL = URL(fileURLWithPath: appPath)
        let spec = ChildLaunchSpec(executable: appURL, config: URL(fileURLWithPath: configPath),
                                   module: URL(fileURLWithPath: modulePath), fixture: URL(fileURLWithPath: fixturePath))
        _ = try spec.arguments(projectRoot: URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true),
                               privateRoot: root, expectedConfigSHA256: expected["config_sha256"] ?? "")
        let permission = NativeChildAdapters.permissionPreflight()
        guard permission.postEvents && permission.screenCapture else {
            receipt = recoverySessionReceipt(batchID: batchID, sequence: sequence, request: request,
                publicSessions: [], privateSessions: [], outcome: "no-go", blocker: "permission-unavailable",
                synthetic: false)
            try writeExclusive(receipt, receiptPath); return 0
        }
        guard NativeChildAdapters.existingPinnedAppInstances(appURL) == .absent else {
            receipt = recoverySessionReceipt(batchID: batchID, sequence: sequence, request: request,
                publicSessions: [], privateSessions: [], outcome: "no-go",
                blocker: "current-process-admission-incomplete-or-present", synthetic: false)
            try writeExclusive(receipt, receiptPath); return 0
        }
        var publicSessions: [JSON] = []
        var privateSessions: [JSON] = []
        var blocker: String? = nil
        var stageFailure: JSON? = nil
        var activityKnown = true
        do {
            let value = try await runAuditedAdmittedSession(sequence: sequence, priorAuditValid: priorAuditValid, admission: {
                NativeChildAdapters.existingPinnedAppInstances(appURL)
            }, run: { admittedSequence in
                try await NativeChildController.session(admittedSequence, spec: spec, authorization: auth,
                    root: root, claimURL: claims.appendingPathComponent("claim-\(admittedSequence).json"), successorBatchID: batchID)
            })
            publicSessions.append(value.publicFacts); privateSessions.append(value.privateFacts)
            if !value.passed { blocker = "session-incomplete" }
        } catch let failure as StageReceiptFailure {
            blocker = "session-incomplete"
            stageFailure = stageFailureRecord(sequence: sequence, failure: failure,
                                              provenance: "audited-native", synthetic: false)
            activityKnown = false
        } catch {
            blocker = "session-incomplete"
            let primary = ReceiptWriteFailure(operation: .processLaunch, code: "session_incomplete",
                                              errnoValue: nil, output: .unknown)
            let failure = StageReceiptFailure(completed: "session_started", failed: "session_execution",
                claim: "consumed", launch: "unknown", ownership: "unknown", terminal: "unknown",
                cleanup: "unknown", primary: primary)
            stageFailure = stageFailureRecord(sequence: sequence, failure: failure,
                                              provenance: "audited-native", synthetic: false)
            activityKnown = false
        }
        receipt = recoverySessionReceipt(batchID: batchID, sequence: sequence, request: request,
            publicSessions: publicSessions, privateSessions: privateSessions,
            outcome: blocker == nil && publicSessions.count == 1 ? "session-pass" : "no-go",
            blocker: blocker as Any? ?? (publicSessions.count == 1 ? NSNull() : "session-incomplete"),
            synthetic: false, stageFailure: stageFailure as Any? ?? NSNull(), activityKnown: activityKnown)
        try writeExclusive(receipt, receiptPath)
        return 0
    } catch {
        receipt["blocker"] = "invalid-or-incomplete-successor-receipt"
        do { try writeExclusive(receipt, receiptPath) } catch { }
        return 1
    }
}

/// External boundaries only; request validation, session and receipt code are shared.
struct PrivateRecoveryContext {
    let projectRoot: URL
    let synthetic: Bool
    let permission: () -> (postEvents: Bool, screenCapture: Bool)
    let environment: ((URL, JSON, Int) -> SessionEnvironment)?

    static func live() -> PrivateRecoveryContext {
        PrivateRecoveryContext(projectRoot: URL(fileURLWithPath: FileManager.default.currentDirectoryPath,
            isDirectory: true).standardizedFileURL, synthetic: false,
            permission: { NativeChildAdapters.permissionPreflight() }, environment: nil)
    }

    static func offline(projectRoot: URL, fault: PrivateSessionFault = .none) -> PrivateRecoveryContext {
        PrivateRecoveryContext(projectRoot: projectRoot.standardizedFileURL, synthetic: true,
            permission: { (true, true) }, environment: { root, request, sequence in
                fakeSessionEnvironment(root: root, request: request, claimNumber: sequence,
                    sequence: sequence, failCapture: false, privateRoute: true, consumePrivateClaim: true,
                    privateFault: fault)
            })
    }
}

private enum PrivateRouteDiagnosticStage: String {
    case requestRead = "request-read"
    case requestDecode = "request-decode"
    case authorization = "authorization"
    case pathReservationSource = "path-reservation-source"
    case priorAudit = "prior-audit"
    case capabilityPreflight = "capability-preflight"
    case sessionExecution = "session-execution"
    case receiptVersioning = "receipt-versioning"
    case receiptPersistence = "receipt-persistence"
}

private struct PrivateRouteDiagnosticContext {
    var requestRaw: Data?
    var identity: JSON?
    var schema: String?
}

private func privateRouteDiagnosticIdentity(_ raw: Data) -> (String, JSON)? {
    guard uniqueFlatKeys(raw), let request = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          let schema = request["schema"] as? String,
          schema == "genewhip-private-route-request.v1" || schema == "genewhip-private-route-request.v2",
          request["policy"] as? String == "D-22",
          Set(request.keys) == Set(["schema", "policy", "batch_id", "sequence", "first_audit_sha256",
            "private_root", "config", "app", "module", "fixture", "claim_root", "reservation_root",
            "reservation_owner", "reservation_token", "authority", "decision", "expected"] +
            (schema == "genewhip-private-route-request.v2" ?
                ["dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"] : [])),
          let batchID = request["batch_id"] as? String,
          batchID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
          let sequence = strictJSONInteger(request["sequence"]), (1...2).contains(sequence),
          let expectedValues = request["expected"] as? [String: String],
          ["private_root", "config", "app", "module", "fixture", "claim_root", "reservation_root",
           "reservation_owner", "reservation_token"].allSatisfy({ request[$0] is String }),
          request["authority"] is JSON, request["decision"] is JSON,
          request["first_audit_sha256"] != nil else { return nil }
    if schema == "genewhip-private-route-request.v2" {
        guard Set(expectedValues.keys) == Set(["app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
            "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256", "authority_sha256",
            "review_sha256", "readiness_sha256", "portable_marker_sha256", "source_sha256",
            "readiness_path", "review_path"]),
            expectedValues.filter({ $0.key.hasSuffix("sha256") }).count == 12,
            expectedValues.filter({ $0.key.hasSuffix("sha256") }).values.allSatisfy({
                $0.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
            }),
            let clearance = request["dispatch_clearance_sha256"] as? String,
            clearance.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
            let clearancePath = request["dispatch_clearance_path"] as? String,
            !clearancePath.hasPrefix("/"), !clearancePath.contains("\\"),
            !clearancePath.split(separator: "/").contains(".."),
            (request["runtime_dispatch"] as? [String]) == ["prelaunch", "runtime", "action-refresh"] else { return nil }
        if sequence == 1 {
            guard request["first_audit_sha256"] is NSNull else { return nil }
        } else {
            guard let prior = request["first_audit_sha256"] as? String,
                  prior.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { return nil }
        }
    }
    var identity: JSON = ["batch_id": batchID, "sequence": sequence]
    let known = ["install_manifest_sha256", "portable_marker_sha256", "config_sha256",
                 "reservation_sha256", "authority_sha256", "review_sha256",
                 "readiness_sha256", "source_sha256"]
    var retained: JSON = [:]
    for key in known {
        if let value = expectedValues[key], value.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil {
            retained[key] = value
        }
    }
    identity["expected"] = retained
    if schema == "genewhip-private-route-request.v2" {
        identity["request_sha256"] = SHA256.hash(data: raw).map({ String(format: "%02x", $0) }).joined()
        identity["request_version"] = schema
        identity["dispatch_clearance_sha256"] = request["dispatch_clearance_sha256"]
    }
    return (schema, identity)
}

private func projectPrivateRouteDiagnostic(_ context: PrivateRouteDiagnosticContext,
        stage: PrivateRouteDiagnosticStage, status: String, synthetic: Bool) -> JSON {
    let identity = context.identity ?? [:]
    let expected = identity["expected"] as? JSON ?? [:]
    let prelaunch: Bool
    switch stage {
    case .requestRead, .requestDecode, .authorization, .pathReservationSource, .priorAudit, .capabilityPreflight:
        prelaunch = true
    case .sessionExecution, .receiptVersioning, .receiptPersistence:
        prelaunch = false
    }
    let stageFailure: Any
    if let sequence = identity["sequence"] as? Int {
        stageFailure = ["schema": "private-route-diagnostic-failure.v1",
            "provenance": synthetic ? "offline-synthetic" : "audited-native",
            "sequence": sequence, "stage": stage.rawValue, "status": status,
            "launch_state": prelaunch ? "not_invoked" : "unknown",
            "app_child_identity": "unknown", "app_child_activity": "unknown",
            "app_child_cleanup": "unknown", "synthetic": synthetic, "acceptance_eligible": false]
    } else { stageFailure = NSNull() }
    let permissionQueries: Any
    if synthetic { permissionQueries = 0 }
    else if [.requestRead, .requestDecode, .authorization, .pathReservationSource, .priorAudit].contains(stage) {
        permissionQueries = 0
    } else if stage == .capabilityPreflight { permissionQueries = NSNull() }
    else { permissionQueries = 1 }
    var receipt: JSON = ["schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
        "batch_id": identity["batch_id"] ?? NSNull(), "sequence": identity["sequence"] ?? NSNull(),
        "install_manifest_sha256": expected["install_manifest_sha256"] ?? NSNull(),
        "portable_marker_sha256": expected["portable_marker_sha256"] ?? NSNull(),
        "config_sha256": expected["config_sha256"] ?? NSNull(),
        "reservation_sha256": expected["reservation_sha256"] ?? NSNull(),
        "authority_sha256": expected["authority_sha256"] ?? NSNull(),
        "review_sha256": expected["review_sha256"] ?? NSNull(),
        "readiness_sha256": expected["readiness_sha256"] ?? NSNull(),
        "source_sha256": expected["source_sha256"] ?? NSNull(),
        "synthetic": synthetic, "acceptance_eligible": false,
        "native_activity": ["launches": prelaunch ? 0 as Any : NSNull(),
            "key_events": prelaunch ? 0 as Any : NSNull(), "captures": prelaunch ? 0 as Any : NSNull(),
            "permission_queries": permissionQueries, "global_process_queries": 0],
        "outcome": "no-go", "blocker": "diagnostic-\(stage.rawValue):\(status)",
        "sessions": [], "private_sessions": [], "expected": expected, "stage_failure": stageFailure]
    if let requestVersion = identity["request_version"], let requestSHA = identity["request_sha256"] {
        receipt["schema"] = "genewhip-retroarch-private-route-receipt.v2"
        receipt["request_version"] = requestVersion
        receipt["request_sha256"] = requestSHA
        receipt["dispatch_clearance_sha256"] = identity["dispatch_clearance_sha256"] ?? NSNull()
    }
    return receipt
}

private func stablePrivateRouteDiagnosticStatus(_ error: Error) -> String {
    if let error = error as? HarnessError {
        switch error {
        case .authorization: return "authorization-denied"
        case .unsafeRequest: return "unsafe-request"
        case .receipt: return "receipt-invalid"
        case .arguments: return "arguments-invalid"
        case .processIdentity: return "process-identity-invalid"
        case .cleanupUnconfirmed: return "cleanup-unconfirmed"
        case .deadline: return "deadline-expired"
        }
    }
    if error is StageReceiptFailure { return "stage-receipt-failure" }
    if error is ReceiptWriteFailure { return "receipt-write-failure" }
    return "operation-failed"
}

func nativePrivateRecoveryBatch(requestPath: String, receiptPath: String,
                                context: PrivateRecoveryContext = .live()) async -> Int32 {
    let nativeCallsBefore = NativeSessionCallSpy.snapshot()
    if !context.synthetic && privateCaptureDispatchHeld() &&
       !privateSuccessorClearanceMatches(requestPath: requestPath) {
        let nativeCallDelta = NativeSessionCallSpy.snapshot() - nativeCallsBefore
        guard nativeCallDelta == 0 else { return 1 }
        let heldReceipt: JSON = ["schema": "private-native-dispatch-hold.v1",
            "outcome": "no-go", "blocker": "capture-dispatch-held", "native_calls": 0,
            "native_call_spy_delta": nativeCallDelta,
            "acceptance_eligible": false, "native_activity": ["permission_queries": 0,
                "launches": 0, "key_events": 0, "captures": 0, "global_process_queries": 0]]
        do { try writeExclusive(heldReceipt, receiptPath); return 0 }
        catch { return 1 }
    }
    let receiptURL = URL(fileURLWithPath: receiptPath).standardizedFileURL
    var receipt: JSON = [:]
    var privateDiagnosticContext = PrivateRouteDiagnosticContext(requestRaw: nil, identity: nil, schema: nil)
    var failureStage = PrivateRouteDiagnosticStage.requestRead
    var receiptPersistenceAttempted = false
    do {
        failureStage = .requestRead
        let raw = try readPrivate(requestPath)
        privateDiagnosticContext.requestRaw = raw
        failureStage = .requestDecode
        guard uniqueFlatKeys(raw), let request = try JSONSerialization.jsonObject(with: raw) as? JSON,
              let requestSchema = request["schema"] as? String,
              requestSchema == "genewhip-private-route-request.v1" ||
                requestSchema == "genewhip-private-route-request.v2",
              Set(request.keys) == Set(["schema", "policy", "batch_id", "sequence", "first_audit_sha256",
                "private_root", "config", "app", "module", "fixture", "claim_root", "reservation_root",
                "reservation_owner", "reservation_token", "authority", "decision", "expected"] +
                (requestSchema == "genewhip-private-route-request.v2" ?
                    ["dispatch_clearance_path", "dispatch_clearance_sha256", "runtime_dispatch"] : [])),
              requestSchema != "genewhip-private-route-request.v2" ||
                ((request["dispatch_clearance_path"] as? String) != nil &&
                 (request["dispatch_clearance_sha256"] as? String)?.range(of: "^[0-9a-f]{64}$",
                    options: .regularExpression) != nil &&
                 (request["runtime_dispatch"] as? [String]) == ["prelaunch", "runtime", "action-refresh"]),
              request["policy"] as? String == "D-22",
              let batchID = request["batch_id"] as? String,
              batchID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
              let sequence = strictJSONInteger(request["sequence"]), (1...2).contains(sequence),
              let rootPath = request["private_root"] as? String,
              let configPath = request["config"] as? String,
              let appPath = request["app"] as? String,
              let modulePath = request["module"] as? String,
              let fixturePath = request["fixture"] as? String,
              let claimRootPath = request["claim_root"] as? String,
              let reservationRootPath = request["reservation_root"] as? String,
              let reservationOwner = request["reservation_owner"] as? String,
              let reservationToken = request["reservation_token"] as? String,
              let authority = request["authority"] as? JSON,
              let decision = request["decision"] as? JSON,
              let expected = request["expected"] as? [String: String],
              request["source_sha256"] == nil,
              let firstAudit = request["first_audit_sha256"],
              let sourceSHA = expected["source_sha256"],
              request["policy"] as? String == "D-22" else { throw HarnessError.unsafeRequest }
        if let captured = privateRouteDiagnosticIdentity(raw) {
            privateDiagnosticContext.schema = captured.0
            privateDiagnosticContext.identity = captured.1
        }
        failureStage = .authorization
        guard requestSchema != "genewhip-private-route-request.v2" ||
              privateSuccessorClearanceMatches(requestPath: requestPath) else { throw HarnessError.unsafeRequest }
        let auth = try ReviewedRouteAuthorization.validatePrivateRoute(authority: authority, decision: decision,
                                                                        expected: expected)
        let projectRoot = context.projectRoot
        let privateBase = projectRoot.appendingPathComponent("build/phase9-private-retroarch", isDirectory: true)
        let root = URL(fileURLWithPath: rootPath, isDirectory: true).standardizedFileURL
        let claims = URL(fileURLWithPath: claimRootPath, isDirectory: true).standardizedFileURL
        let expectedBatchParent = privateBase.appendingPathComponent("batches", isDirectory: true)
        let appURL = URL(fileURLWithPath: appPath).standardizedFileURL
        let configURL = URL(fileURLWithPath: configPath).standardizedFileURL
        let receiptExpected = root.appendingPathComponent("controller-receipt-\(sequence).json").standardizedFileURL
        failureStage = .pathReservationSource
        guard root.deletingLastPathComponent() == expectedBatchParent, root.lastPathComponent == batchID,
              claims == root.appendingPathComponent("claims", isDirectory: true),
              configURL == root.appendingPathComponent("retroarch.cfg"),
              appURL == privateBase.appendingPathComponent("install/RetroArch.app/Contents/MacOS/RetroArch"),
              reservationRootPath == privateBase.path, reservationOwner == batchID,
              receiptURL == receiptExpected,
              modulePath == projectRoot.appendingPathComponent("build/phase9-regression/genewhip_libretro.dylib").path,
              fixturePath == projectRoot.appendingPathComponent("fixtures/independent-game-v2/game.bin").path,
              validatePrivateRouteReservation(root: privateBase, owner: reservationOwner,
                  token: reservationToken, expectedSHA256: expected["reservation_sha256"] ?? ""),
              fileSHA256(appURL) == expected["app_sha256"],
              fileSHA256(URL(fileURLWithPath: modulePath)) == expected["module_sha256"],
              fileSHA256(URL(fileURLWithPath: fixturePath)) == expected["fixture_sha256"],
              (try? Data(contentsOf: URL(fileURLWithPath: configPath))) != nil,
              fileSHA256(configURL) == expected["config_sha256"] else { throw HarnessError.unsafeRequest }
        let priorAuditValid: Bool
        failureStage = .priorAudit
        if sequence == 1 {
            guard firstAudit is NSNull else { throw HarnessError.authorization }
            priorAuditValid = false
        } else {
            guard let prior = firstAudit as? String,
                  validPrivatePriorSessionAudit(root: root, batchID: batchID, priorDigest: prior,
                    sourceSHA: sourceSHA, reviewSHA: expected["review_sha256"] ?? "",
                    readinessSHA: expected["readiness_sha256"] ?? "", synthetic: context.synthetic) else { throw HarnessError.authorization }
            priorAuditValid = true
        }
        let spec = ChildLaunchSpec(executable: appURL, config: configURL,
            module: URL(fileURLWithPath: modulePath), fixture: URL(fileURLWithPath: fixturePath))
        if requestSchema == "genewhip-private-route-request.v2" {
            failureStage = .capabilityPreflight
            guard let preflight = privateSuccessorCapabilityPreflight(requestPath: requestPath,
                    synthetic: context.synthetic, permission: context.permission,
                    nativeAdapterCall: !context.synthetic) else { throw HarnessError.unsafeRequest }
            if preflight["schema"] as? String == "private-native-dispatch-hold.v2" {
                receipt = preflight
                failureStage = .receiptPersistence
                receiptPersistenceAttempted = true
                try writeExclusive(preflight, receiptURL.path)
                return 0
            }
            guard preflight["schema"] as? String == "phase9-private-successor-capability.v1",
                  preflight["post_events"] as? Bool == true,
                  preflight["screen_capture"] as? Bool == true else { throw HarnessError.authorization }
        } else {
            failureStage = .capabilityPreflight
            let permission = context.permission()
            if !permission.postEvents || !permission.screenCapture {
                receipt = privateRouteSessionReceipt(batchID: batchID, sequence: sequence, request: request,
                    publicSessions: [], privateSessions: [], outcome: "no-go", blocker: "permission-unavailable",
                    synthetic: context.synthetic, launches: 0, keyEvents: 0, captures: 0)
                failureStage = .receiptVersioning
                try versionPrivateRouteReceipt(&receipt, request: request, requestRaw: raw)
                failureStage = .receiptPersistence
                receiptPersistenceAttempted = true
                try writeExclusive(receipt, receiptURL.path)
                return 0
            }
        }
        var publicSessions: [JSON] = []
        var privateSessions: [JSON] = []
        var blocker: String? = nil
        var stageFailure: JSON? = nil
        var activityKnown = true
        failureStage = .sessionExecution
        do {
            let value = try await runAuditedPrivateOwnedSession(sequence: sequence,
                priorAuditValid: priorAuditValid, run: { admittedSequence in
                    try await NativeChildController.session(admittedSequence, spec: spec, authorization: auth,
                        root: root, claimURL: claims.appendingPathComponent("claim-\(admittedSequence).json"),
                        successorBatchID: batchID, policy: .privateOwnedChild, privateRouteClaim: true,
                        injectedEnvironment: context.environment?(root, request, admittedSequence))
                })
            publicSessions.append(value.publicFacts)
            privateSessions.append(value.privateFacts)
            if !value.passed {
                blocker = "session-incomplete"
                if value.privateFacts["failure"] is String { activityKnown = false }
            }
        } catch let failure as StageReceiptFailure {
            blocker = "session-incomplete"
            stageFailure = stageFailureRecord(sequence: sequence, failure: failure,
                provenance: context.synthetic ? "offline-synthetic" : "audited-native", synthetic: context.synthetic)
            activityKnown = failure.launch == "not_invoked"
        } catch {
            blocker = "session-incomplete"
            let primary = ReceiptWriteFailure(operation: .processLaunch, code: "session_incomplete",
                errnoValue: nil, output: .unknown)
            let failure = StageReceiptFailure(completed: "session_started", failed: "session_execution",
                claim: "consumed", launch: "unknown", ownership: "unknown", terminal: "unknown",
                cleanup: "unknown", primary: primary)
            stageFailure = stageFailureRecord(sequence: sequence, failure: failure,
                provenance: context.synthetic ? "offline-synthetic" : "audited-native", synthetic: context.synthetic)
            activityKnown = false
        }
        receipt = privateRouteSessionReceipt(batchID: batchID, sequence: sequence, request: request,
            publicSessions: publicSessions, privateSessions: privateSessions,
            outcome: blocker == nil && !publicSessions.isEmpty ? "session-pass" : "no-go",
            blocker: blocker as Any? ?? NSNull(), synthetic: context.synthetic,
            launches: publicSessions.isEmpty ? (activityKnown ? 0 : NSNull() as Any) : 1,
            keyEvents: activityKnown ? privateSessions.reduce(0) { $0 + (($1["events"] as? [JSON])?.count ?? 0) } as Any : NSNull(),
            captures: activityKnown ? privateSessions.reduce(0) { $0 + (($1["capture_sha256"] as? [String])?.count ?? 0) } as Any : NSNull(),
            stageFailure: stageFailure as Any? ?? NSNull())
        failureStage = .receiptVersioning
        try versionPrivateRouteReceipt(&receipt, request: request, requestRaw: raw)
        failureStage = .receiptPersistence
        receiptPersistenceAttempted = true
        try writeExclusive(receipt, receiptURL.path)
        return 0
    } catch {
        guard !receiptPersistenceAttempted else {
            fputs("FAIL private-route diagnostic-persistence-failed stage=\(failureStage.rawValue)\n", stderr)
            return 1
        }
        if receipt.isEmpty {
            receipt = projectPrivateRouteDiagnostic(privateDiagnosticContext, stage: failureStage,
                status: stablePrivateRouteDiagnosticStatus(error), synthetic: context.synthetic)
        } else {
            receipt["blocker"] = "diagnostic-\(failureStage.rawValue):\(stablePrivateRouteDiagnosticStatus(error))"
            receipt["outcome"] = "no-go"
            receipt["acceptance_eligible"] = false
        }
        do { try writeExclusive(receipt, receiptURL.path) }
        catch { fputs("FAIL private-route diagnostic-persistence-failed stage=\(failureStage.rawValue)\n", stderr) }
        return 1
    }
}

func versionPrivateRouteReceipt(_ receipt: inout JSON, request: JSON, requestRaw: Data) throws {
    guard request["schema"] as? String == "genewhip-private-route-request.v2" else { return }
    guard let clearanceSHA = request["dispatch_clearance_sha256"] as? String else {
        throw HarnessError.unsafeRequest
    }
    receipt["schema"] = "genewhip-retroarch-private-route-receipt.v2"
    receipt["request_version"] = "genewhip-private-route-request.v2"
    receipt["request_sha256"] = SHA256.hash(data: requestRaw).map({ String(format: "%02x", $0) }).joined()
    receipt["dispatch_clearance_sha256"] = clearanceSHA
}

func privateRouteSessionReceipt(batchID: String, sequence: Int, request: JSON,
    publicSessions: [JSON], privateSessions: [JSON], outcome: String, blocker: Any,
    synthetic: Bool, launches: Any, keyEvents: Any, captures: Any,
    stageFailure: Any = NSNull()) -> JSON {
    let expected = request["expected"] as? JSON ?? [:]
    return ["schema": "genewhip-retroarch-private-route-receipt.v1", "policy": "D-22",
        "batch_id": batchID, "sequence": sequence,
        "install_manifest_sha256": expected["install_manifest_sha256"] ?? NSNull(),
        "portable_marker_sha256": expected["portable_marker_sha256"] ?? NSNull(),
        "config_sha256": expected["config_sha256"] ?? NSNull(),
        "reservation_sha256": expected["reservation_sha256"] ?? NSNull(),
        "authority_sha256": expected["authority_sha256"] ?? NSNull(),
        "review_sha256": expected["review_sha256"] ?? NSNull(),
        "readiness_sha256": expected["readiness_sha256"] ?? NSNull(),
        "source_sha256": expected["source_sha256"] ?? NSNull(),
        "expected": expected, "synthetic": synthetic, "acceptance_eligible": false,
        "native_activity": ["launches": launches, "key_events": keyEvents, "captures": captures,
            "permission_queries": synthetic ? 0 : 1, "global_process_queries": 0],
        "outcome": outcome, "blocker": blocker, "sessions": publicSessions,
        "private_sessions": privateSessions, "stage_failure": stageFailure]
}

func projectPrivateRouteSession(_ result: NativeSessionResult,
                                authorization: ReviewedRouteAuthorization) -> NativeSessionResult {
    var publicFacts = result.publicFacts
    var privateFacts = result.privateFacts
    for key in ["app_sha256", "module_sha256", "config_sha256", "fixture_sha256"] {
        privateFacts[key] = authorization.fields[key] ?? ""
    }
    if let events = privateFacts["events"] as? [JSON] {
        let edgeNames = ["enterDown": "enter-down", "enterUp": "enter-up",
                         "dDown": "d-down", "dUp": "d-up"]
        privateFacts["events"] = events.map { event in
            var projected = event
            if let edge = event["edge"] as? String { projected["edge"] = edgeNames[edge] ?? edge }
            return projected
        }
        if let publicEdges = publicFacts["event_edges"] as? [String] {
            let publicNames = ["start-down": "enter-down", "start-up": "enter-up",
                               "right-down": "d-down", "right-up": "d-up"]
            publicFacts["event_edges"] = publicEdges.map { publicNames[$0] ?? $0 }
        }
    }
    for key in ["install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256",
                "authority_sha256", "review_sha256", "readiness_sha256", "source_sha256",
                "portable_marker_sha256"] {
        publicFacts[key] = authorization.fields[key] ?? ""
        privateFacts[key] = authorization.fields[key] ?? ""
    }
    publicFacts["policy"] = "D-22"
    privateFacts["policy"] = "D-22"
    return NativeSessionResult(publicFacts: publicFacts, privateFacts: privateFacts, passed: result.passed)
}

func validPrivatePriorSessionAudit(root: URL, batchID: String, priorDigest: String,
    sourceSHA: String, reviewSHA: String, readinessSHA: String, synthetic: Bool = false) -> Bool {
    let path = root.appendingPathComponent("session-1-audit.json")
    let receiptPath = root.appendingPathComponent("controller-receipt-1.json")
    guard fileSHA256(path) == priorDigest, let raw = try? readPrivate(path.path), uniqueFlatKeys(raw),
          let receiptRaw = try? readPrivate(receiptPath.path),
          uniqueFlatKeys(receiptRaw),
          let receipt = try? JSONSerialization.jsonObject(with: receiptRaw) as? JSON,
          let value = try? JSONSerialization.jsonObject(with: raw) as? JSON,
          Set(value.keys) == Set(["schema", "policy", "batch_id", "sequence", "outcome", "synthetic",
              "acceptance_eligible", "controller_receipt_sha256", "source_sha256", "review_sha256",
              "readiness_sha256"]), value["schema"] as? String == "private-route-session-audit.v1",
          value["policy"] as? String == "D-22", value["batch_id"] as? String == batchID,
          strictJSONInteger(value["sequence"]) == 1, value["outcome"] as? String == "session-pass",
          value["synthetic"] as? Bool == synthetic, value["acceptance_eligible"] as? Bool == false,
          value["controller_receipt_sha256"] as? String == SHA256.hash(data: receiptRaw)
            .map({ String(format: "%02x", $0) }).joined(),
          value["source_sha256"] as? String == sourceSHA, value["review_sha256"] as? String == reviewSHA,
          value["readiness_sha256"] as? String == readinessSHA,
          (receipt["schema"] as? String == "genewhip-retroarch-private-route-receipt.v1" ||
           receipt["schema"] as? String == "genewhip-retroarch-private-route-receipt.v2"),
          receipt["policy"] as? String == "D-22", receipt["batch_id"] as? String == batchID,
          strictJSONInteger(receipt["sequence"]) == 1, receipt["outcome"] as? String == "session-pass",
          receipt["blocker"] is NSNull, receipt["synthetic"] as? Bool == synthetic,
          receipt["acceptance_eligible"] as? Bool == false, receipt["stage_failure"] is NSNull,
          let activity = receipt["native_activity"] as? JSON,
          strictJSONInteger(activity["launches"]) == 1, strictJSONInteger(activity["permission_queries"]) == (synthetic ? 0 : 1),
          strictJSONInteger(activity["global_process_queries"]) == 0,
          let publicSessions = receipt["sessions"] as? [JSON], publicSessions.count == 1,
          let privateSessions = receipt["private_sessions"] as? [JSON], privateSessions.count == 1 else { return false }
    if receipt["schema"] as? String == "genewhip-retroarch-private-route-receipt.v2" {
        let requestURL = root.appendingPathComponent("request-1.json")
        let expectedPaths: [String: String] = [
            "readiness_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-READINESS.json",
            "review_path": ".planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-48-REVIEW.md"
        ]
        let expectedHashes: Set<String> = ["app_sha256", "module_sha256", "fixture_sha256", "config_sha256",
            "install_manifest_sha256", "install_manifest_file_sha256", "reservation_sha256", "authority_sha256",
            "review_sha256", "readiness_sha256", "portable_marker_sha256", "source_sha256"]
        guard let requestRaw = try? readPrivate(requestURL.path), uniqueFlatKeys(requestRaw),
              privateSuccessorClearanceMatches(requestPath: requestURL.path),
              let request = try? JSONSerialization.jsonObject(with: requestRaw) as? JSON,
              request["schema"] as? String == "genewhip-private-route-request.v2",
              request["batch_id"] as? String == batchID, strictJSONInteger(request["sequence"]) == 1,
              request["first_audit_sha256"] is NSNull,
              let requestExpected = request["expected"] as? [String: String],
              let receiptExpected = receipt["expected"] as? JSON,
              Set(requestExpected.keys) == expectedHashes.union(expectedPaths.keys),
              expectedPaths.allSatisfy({ requestExpected[$0.key] == $0.value }),
              expectedHashes.allSatisfy({ requestExpected[$0]?.range(of: "^[0-9a-f]{64}$",
                  options: .regularExpression) != nil }),
              NSDictionary(dictionary: receiptExpected).isEqual(to: requestExpected),
              receipt["request_version"] as? String == request["schema"] as? String,
              receipt["request_sha256"] as? String == SHA256.hash(data: requestRaw)
                  .map({ String(format: "%02x", $0) }).joined(),
              receipt["dispatch_clearance_sha256"] as? String == request["dispatch_clearance_sha256"] as? String,
              let authority = request["authority"] as? JSON,
              let decision = request["decision"] as? JSON else { return false }
        var joined = authority
        for (key, value) in requestExpected { joined[key] = value }
        guard NSDictionary(dictionary: decision).isEqual(to: joined) else { return false }
    }
    let publicSession = publicSessions[0], privateSession = privateSessions[0]
    guard publicSession["normal_exit_reason"] as? String == "exit",
          strictJSONInteger(publicSession["normal_exit_status"]) == 0,
          publicSession["wait_reaped"] as? Bool == true,
          publicSession["same_window_owner"] as? Bool == true,
          publicSession["same_window_identity"] as? Bool == true,
          privateSession["termination_reason"] as? String == "exit",
          strictJSONInteger(privateSession["termination_status"]) == 0,
          privateSession["cleanup_confirmed"] as? Bool == true,
          privateSession["failure"] is NSNull,
          privatePrivateControllerWasReaped(root: root) else { return false }
    return true
}

func privatePrivateControllerWasReaped(root: URL) -> Bool {
    let ownerURL = root.appendingPathComponent("controller-owner-1.json")
    let processURL = root.appendingPathComponent("controller-process-1.json")
    guard let ownerRaw = try? readPrivate(ownerURL.path), uniqueFlatKeys(ownerRaw),
          let processRaw = try? readPrivate(processURL.path), uniqueFlatKeys(processRaw),
          let owner = try? JSONSerialization.jsonObject(with: ownerRaw) as? JSON,
          let processReceipt = try? JSONSerialization.jsonObject(with: processRaw) as? JSON,
          Set(owner.keys) == Set(["pid", "pgid", "status", "process_group_cleanup"]),
          let pid = strictJSONInteger(owner["pid"]), pid > 0,
          strictJSONInteger(owner["pgid"]) == pid, owner["status"] as? String == "started",
          owner["process_group_cleanup"] as? String == "pending",
          Set(processReceipt.keys) == Set(["processes"]),
          let processes = processReceipt["processes"] as? [JSON], processes.count == 1 else { return false }
    let process = processes[0]
    return strictJSONInteger(process["pid"]) == pid && strictJSONInteger(process["pgid"]) == pid &&
        process["status"] as? String == "completed" && strictJSONInteger(process["returncode"]) == 0 &&
        process["process_group_cleanup"] as? String == "confirmed" &&
        (process["wall_seconds"] as? Double).map { $0 >= 0 && $0 <= 300 } == true
}

func main() -> Int32 {
    let args = Array(CommandLine.arguments.dropFirst())
    if args.count == 7, args[0] == "--private-route-diagnostic-catch-contract",
       args[1] == "--request", args[3] == "--receipt", args[5] == "--project-root" {
        let root = URL(fileURLWithPath: args[6], isDirectory: true).standardizedFileURL
        return runAsyncCommandPumpingMainRunLoop {
            await nativePrivateRecoveryBatch(requestPath: args[2], receiptPath: args[4],
                context: .offline(projectRoot: root))
        }
    }
    if args.count == 4, args[0] == "--private-route-diagnostic-projection-contract",
       args[1] == "--request", args[3].hasPrefix("--stage=") {
        let before = NativeSessionCallSpy.snapshot()
        let raw = try? readPrivate(args[2])
        let identity = raw.flatMap(privateRouteDiagnosticIdentity)
        guard let identity, let stage = PrivateRouteDiagnosticStage(rawValue: String(args[3].dropFirst(8))) else {
            return 1
        }
        let context = PrivateRouteDiagnosticContext(requestRaw: raw, identity: identity.1, schema: identity.0)
        let receipt = projectPrivateRouteDiagnostic(context, stage: stage,
            status: stage == .capabilityPreflight ? "capability-query-unknown" : "session-execution-failed",
            synthetic: false)
        let result: JSON = ["receipt": receipt,
            "test_contract_native_call_delta": NativeSessionCallSpy.snapshot() - before,
            "test_contract_fixture": "synthetic"]
        guard let encoded = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]) else { return 1 }
        FileHandle.standardOutput.write(encoded)
        FileHandle.standardOutput.write(Data([0x0a]))
        return 0
    }
    if args.count == 3, args[0] == "--successor-clearance-contract", args[1] == "--request" {
        guard privateSuccessorClearanceMatches(requestPath: args[2], diagnostic: true) else { return 1 }
        print("PASS successor-clearance source-bound-reviews canonical-config native_calls=0")
        return 0
    }
    if args.count == 3, args[0] == "--controller-admission-contract", args[1] == "--request" {
        guard let proof = privateSuccessorControllerAdmissionProof(requestPath: args[2]),
              let raw = try? JSONSerialization.data(withJSONObject: proof, options: [.sortedKeys]) else { return 1 }
        FileHandle.standardOutput.write(raw)
        FileHandle.standardOutput.write(Data([0x0a]))
        return 0
    }
    if args.count == 7, args[0] == "--dispatch-hold-contract", args[1] == "--request",
       args[3] == "--receipt", args[5] == "--permission" {
        let result = args[6]
        guard ["true", "false", "error"].contains(result),
              let value = privateSuccessorCapabilityPreflight(requestPath: args[2], synthetic: true,
                permission: {
                    if result == "error" { throw HarnessError.authorization }
                    return (result == "true", result == "true")
                }, nativeAdapterCall: false),
              let encoded = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return 1 }
        if value["schema"] as? String == "private-native-dispatch-hold.v2" {
            do { try writeExclusive(value, args[4]) } catch { return 1 }
        }
        FileHandle.standardOutput.write(encoded)
        FileHandle.standardOutput.write(Data([0x0a]))
        return 0
    }
    if args.count == 3, args[0] == "--successor-capability-preflight", args[1] == "--request" {
        guard let value = privateSuccessorCapabilityPreflight(requestPath: args[2], synthetic: false,
                permission: { NativeChildAdapters.permissionPreflight() }, nativeAdapterCall: true),
              let encoded = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return 1 }
        FileHandle.standardOutput.write(encoded)
        FileHandle.standardOutput.write(Data([0x0a]))
        return 0
    }
    if (args.count == 7 || args.count == 9), args[0] == "--offline-private-recovery-session", args[1] == "--request",
       args[3] == "--receipt", args[5] == "--project-root" {
        guard args.count == 7 || args[7] == "--fault",
              let fault = PrivateSessionFault(rawValue: args.count == 9 ? args[8] : "none") else { return 1 }
        let before = NativeSessionCallSpy.snapshot()
        return runAsyncCommandPumpingMainRunLoop {
            let code = await nativePrivateRecoveryBatch(requestPath: args[2], receiptPath: args[4],
                context: .offline(projectRoot: URL(fileURLWithPath: args[6], isDirectory: true), fault: fault))
            return NativeSessionCallSpy.snapshot() == before ? code : 1
        }
    }
    if args.count == 5, args[0] == "--private-route-session-contract", args[1] == "--root", args[3] == "--request" {
        return runAsyncCommandPumpingMainRunLoop {
            await offlinePrivateOwnedSessionContract(rootPath: args[2], requestPath: args[4]) ? 0 : 1
        }
    }
    if args.count == 9, args[0] == "--private-install-manifest-contract", args[1] == "--app",
       args[3] == "--manifest", args[5] == "--tree", args[7] == "--manifest-sha" {
        let valid = privateInstallManifestMatches(app: URL(fileURLWithPath: args[2], isDirectory: true),
            manifestURL: URL(fileURLWithPath: args[4]), treeSHA256: args[6], manifestFileSHA256: args[8])
        guard valid else { return 1 }
        print("PASS complete-private-install-manifest synthetic=true native_calls=0")
        return 0
    }
    if args.count == 5, args[0] == "--admission-only", args[1] == "--request", args[3] == "--receipt" {
        if #available(macOS 13.0, *) { return nativeAdmissionOnly(requestPath: args[2], receiptPath: args[4]) }
        return 1
    }
    if args.count == 1, args[0] == "--admission-query-contract" {
        guard offlineAdmissionQueryContract() else { return 1 }
        print("PASS admission-only-query statuses=absent,present,ambiguous,incomplete uid-list=bounded-growth-exact-full-retried=success metadata=identity,path errno=not-found,denied,other,unexpected-size zombie=SZOMB-coherent-pid-uid-start-status-only retry-once=persistent-fail-closed cap=4MiB deadline=5s permission_queries=0 launches=0 key_events=0 captures=0 termination_attempts=0 native_calls=0")
        return 0
    }
    if args.count == 11, (args[0] == "--prior-audit-contract" || args[0] == "--valid-prior-audit-contract"), args[1] == "--root", args[3] == "--batch",
       args[5] == "--source", args[7] == "--review", args[9] == "--readiness" {
        let root = URL(fileURLWithPath: args[2])
        let fileDigest = fileSHA256(root.appendingPathComponent("session-1-audit.json")) ?? ""
        let valid = validPriorSessionAudit(root: root, batchID: args[4], priorDigest: fileDigest,
                                         sourceSHA: args[6], reviewSHA: args[8], readinessSHA: args[10])
        if args[0] == "--valid-prior-audit-contract" {
            guard valid else { return 1 }
            print("PASS prior-session-audit durable-positive-proof-admitted native_calls=0")
        } else {
            guard !valid else { return 1 }
            print("PASS prior-session-audit malformed-proof-rejected native_calls=0")
        }
        return 0
    }
    if args.count == 11, args[0] == "--private-prior-audit-contract", args[1] == "--root", args[3] == "--batch",
       args[5] == "--source", args[7] == "--review", args[9] == "--readiness" {
        let root = URL(fileURLWithPath: args[2], isDirectory: true)
        let audit = root.appendingPathComponent("session-1-audit.json")
        guard validPrivatePriorSessionAudit(root: root, batchID: args[4],
            priorDigest: fileSHA256(audit) ?? "", sourceSHA: args[6], reviewSHA: args[8],
            readinessSHA: args[10]) else { return 1 }
        print("PASS private-prior-audit binds exact controller receipt native_calls=0")
        return 0
    }
    if args.count == 5, args[0] == "--claim-contract", args[1] == "--root", args[3] == "--batch" {
        let root = URL(fileURLWithPath: args[2], isDirectory: true)
        let claim = root.appendingPathComponent("claims/claim-1.json")
        do {
            guard try NativeChildAdapters.consumeSuccessorClaim(claim, sequence: 1, batchID: args[4]) == 1 else { return 1 }
            do { _ = try NativeChildAdapters.consumeSuccessorClaim(claim, sequence: 1, batchID: args[4]); return 1 }
            catch { }
            print("PASS successor-claim production-consumed-once synthetic=false native_calls=0")
            return 0
        } catch { return 1 }
    }
    if args.count == 3, args[0] == "--admission-contract", args[1] == "--root" {
        let semaphore = DispatchSemaphore(value: 0)
        let result = ExitCodeBox()
        Task.detached {
            result.set(await offlineAdmissionContract(rootPath: args[2]) ? 0 : 1)
            semaphore.signal()
        }
        semaphore.wait()
        guard result.get() == 0 else { return 1 }
        print("PASS exact-executable-admission absent=complete-only present=fail-closed ambiguous=fail-closed incomplete=fail-closed race=fail-closed identity-drift=incomplete truncated=incomplete sole-owned=exact-only session-sequence=fail-closed-before-launch native_calls=0")
        return 0
    }
    if args.count == 7, args[0] == "--successor-session-contract", args[1] == "--root", args[3] == "--batch",
       args[5] == "--payload" {
        let semaphore = DispatchSemaphore(value: 0); let result = ExitCodeBox()
        Task.detached { result.set(await offlineSuccessorSessionContract(rootPath: args[2], batchID: args[4], payloadPath: args[6]) ? 0 : 1); semaphore.signal() }
        semaphore.wait()
        guard result.get() == 0 else { return 1 }
        return 0
    }
    if args.count == 9, args[0] == "--failure-receipt-contract", args[1] == "--root", args[3] == "--batch",
       args[5] == "--request", args[7] == "--receipt" {
        guard offlineRecoveryFailureReceiptContract(requestPath: args[6], receiptPath: args[8], batchID: args[4]) else { return 1 }
        print("PASS failure-receipt-contract bindings=retained diagnostics=durable activity=unknown native_calls=0")
        return 0
    }
    if args.count == 3, args[0] == "--receipt-fault-contract", args[1] == "--root" {
        let semaphore = DispatchSemaphore(value: 0)
        let result = ExitCodeBox()
        Task.detached {
            result.set(await offlineReceiptFaultContract(rootPath: args[2]))
            semaphore.signal()
        }
        semaphore.wait()
        return result.get()
    }
    if args.count == 5, args[0] == "--native-recovery-session", args[1] == "--request", args[3] == "--receipt" {
        return runAsyncCommandPumpingMainRunLoop {
            await nativeRecoveryBatch(requestPath: args[2], receiptPath: args[4])
        }
    }
    if args.count == 5, args[0] == "--native-private-recovery-session", args[1] == "--request", args[3] == "--receipt" {
        return runAsyncCommandPumpingMainRunLoop {
            await nativePrivateRecoveryBatch(requestPath: args[2], receiptPath: args[4])
        }
    }
    if args.count == 5, args[0] == "--native-once", args[1] == "--request", args[3] == "--receipt" {
        return runAsyncCommandPumpingMainRunLoop {
            await nativeOnce(requestPath: args[2], receiptPath: args[4])
        }
    }
    if args.count == 3, args[0] == "--native-call-start-contract", args[1] == "--root" {
        let root = URL(fileURLWithPath: args[2], isDirectory: true).standardizedFileURL
        var info = stat()
        let rootEntries = try? FileManager.default.contentsOfDirectory(atPath: root.path)
        guard lstat(root.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700,
              rootEntries?.isEmpty == true else { return 1 }
        let result = runAsyncCommandPumpingMainRunLoop {
            await offlineBlockingNativeStartContract(root: root) ? 0 : 1
        }
        guard result == 0 else { return 1 }
        print("PASS native-call-start blocking_start_bounded=true earlier_lookup_deadline=true late_worker_sealed=true callback_joined=true cap=true writer_failure_stops_start=true trace_failure_cleanup=true queued_expiry_denied=true blocked_writer_timeout_unblocked=true blocked_session_cleanup=true blocked_publication_cleanup=true capture_preparation_bounded=true window_snapshot_bounded=true preparation_identity_rechecked=true held_key_released=true postseal_publication=false accepted_snapshot_immutable=true synthetic=true acceptance_eligible=false native_calls=0")
        return 0
    }
    if args.count == 1, args[0] == "--main-runloop-pump-contract" {
        guard offlineQueuedMainOperationExpiryContract() else { return 1 }
        let nonce = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased())
        let result = runAsyncCommandPumpingMainRunLoop {
            let deadline = DispatchTime.now().uptimeNanoseconds + 2_000_000_000
            let dispatch = await Task.detached {
                try? runCleanupDispatchHandshake(requestSHA256: String(repeating: "a", count: 64),
                    sourceSHA256: String(repeating: "b", count: 64),
                    controllerSHA256: String(repeating: "c", count: 64), nonce: nonce,
                    workDeadline: deadline)
            }.value
            guard let dispatch, dispatch.executedOnMainThread else { return 1 }
            return await withCheckedContinuation { (continuation: CheckedContinuation<Int32, Never>) in
                DispatchQueue.main.async { continuation.resume(returning: 0) }
            }
        }
        guard result == 0 else { return 1 }
        print("PASS main-runloop-pump queued_main_callback=true queued_operation_expired=true identity_rechecked=true cleanup_dispatch_handshake=true main_thread_execution=true dispatch_deadline_clamped=true synthetic=true acceptance_eligible=false native_calls=0")
        return 0
    }
    guard args.count == 5, args[0] == "--offline-contract", args[1] == "--request", args[3] == "--receipt" else {
        fputs("FAIL child-harness:arguments\n", stderr); return 2
    }
    do {
        let data = try readPrivate(args[2])
        guard let object = try JSONSerialization.jsonObject(with: data) as? JSON else { throw HarnessError.unsafeRequest }
        let request = try OfflineRequest(object)
        if request.scenario == "bounded-capture-timeout" {
            let semaphore = DispatchSemaphore(value: 0)
            let passed = ExitCodeBox()
            Task.detached { passed.set(await offlineLateCallbackContract() ? 0 : 1); semaphore.signal() }
            semaphore.wait()
            guard passed.get() == 0 else { throw HarnessError.deadline }
        }
        let pid: Int32 = request.scenario == "wrong-pid" ? 202 : 101
        let start: UInt64 = ["missing-start", "start-identity-cleanup-failed"].contains(request.scenario) ? 0 : 123456
        let executable = request.scenario == "wrong-executable" ? "/other/RetroArch" : "/Applications/RetroArch.app/Contents/MacOS/RetroArch"
        let reason = request.scenario == "signal-close" ? "uncaughtSignal" : "exit"
        let status: Int32? = request.scenario == "nonzero-close" ? 9 : 0
        let timedOut = request.scenario == "deadline" || request.scenario == "deadline-cleanup"
        let cleanupConfirmed = request.scenario != "deadline-cleanup" && request.scenario != "start-identity-cleanup-failed"
        let normalEdges = [KeyEdge.enterDown, .enterUp, .dDown, .dUp]
        let edges = (request.scenario == "edge-order" ? [KeyEdge.enterDown, .dDown, .enterUp, .dUp] : normalEdges)
            .enumerated().map { index, edge in
                EventReceipt(edge: edge, targetPID: request.scenario == "wrong-pid" ? 202 : 101,
                             targetStartToken: request.scenario == "pid-reuse" ? start + 1 : start,
                             timestampNanos: UInt64(index) * 100_000_000,
                             released: !(index == 1 || index == 3) || request.scenario != "release-failed")
            }
        let owner: Int32 = request.scenario == "wrong-window-owner" ? 202 : 101
        let ownerStart = request.scenario == "pid-reuse" ? start + 1 : start
        let secondID: UInt32 = request.scenario == "replaced-window" ? 6 : 5
        let fresh = request.scenario != "stale-capture"
        let snapshots = [CaptureReceipt(ownerPID: owner, ownerStartToken: ownerStart, windowID: 5, onScreen: true, sameRetainedWindow: true, fresh: fresh),
                         CaptureReceipt(ownerPID: owner, ownerStartToken: ownerStart, windowID: secondID, onScreen: true, sameRetainedWindow: true, fresh: fresh)]
        let output = receipt(request, process: FakeProcess(value: ChildTerminal(pid: pid, startToken: start,
                             executablePath: executable, terminationReason: reason, terminationStatus: status,
                             timedOut: timedOut, cleanupConfirmed: cleanupConfirmed)),
                             events: FakeEvents(value: edges), capture: FakeCapture(value: snapshots),
                             permission: FakePermission(value: request.scenario != "permission-denied"),
                             clock: FakeClock(value: timedOut ? 120_000_000_001 : 1_000_000_000))
        try writeExclusive(output, args[4])
        print("PASS child-receipt")
        return 0
    } catch { fputs("FAIL child-harness:invalid-or-unsafe-input\n", stderr); return 1 }
}

exit(main())
