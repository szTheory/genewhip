#!/usr/bin/env swift
// Offline receipt seam for the D-18 PID/window route.
// This candidate intentionally has no native AppKit, CoreGraphics or ScreenCaptureKit
// adapter: readiness is no-go while the exact app terminal status cannot be observed.
import Foundation
import Darwin
import CoreFoundation

private typealias Object = [String: Any]

private struct Request {
    let schema: Int
    let mode: String
    let scope: String
    let approvedBoundary: Bool
    let sourceReviewed: Bool
    let moduleMatched: Bool
    let effectiveSettingsProven: Bool
    let normalExitStatusObservable: Bool

    init(_ value: Object) throws {
        let expected: Set<String> = ["schema", "mode", "scope", "approved_boundary", "source_reviewed",
                                     "module_matched", "effective_settings_proven", "normal_exit_status_observable"]
        guard Set(value.keys) == expected,
              let schemaN = value["schema"] as? NSNumber,
              CFGetTypeID(schemaN) != CFBooleanGetTypeID(),
              let schema = value["schema"] as? Int, schema == 1,
              let mode = value["mode"] as? String, mode == "offline",
              let scope = value["scope"] as? String, scope == "pid-window-v1",
              let approvedBoundary = Request.bool(value["approved_boundary"]),
              let sourceReviewed = Request.bool(value["source_reviewed"]),
              let moduleMatched = Request.bool(value["module_matched"]),
              let effectiveSettingsProven = Request.bool(value["effective_settings_proven"]),
              let normalExitStatusObservable = Request.bool(value["normal_exit_status_observable"]) else {
            throw ReceiptError.invalidRequest
        }
        self.schema = schema
        self.mode = mode
        self.scope = scope
        self.approvedBoundary = approvedBoundary
        self.sourceReviewed = sourceReviewed
        self.moduleMatched = moduleMatched
        self.effectiveSettingsProven = effectiveSettingsProven
        self.normalExitStatusObservable = normalExitStatusObservable
    }

    private static func bool(_ value: Any?) -> Bool? {
        guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
        return n.boolValue
    }
}

private enum ReceiptError: Error { case invalidRequest, unsafeInput, writeFailed }

// JSONSerialization accepts duplicate object keys with implementation-defined
// last-value behavior. This request is a flat object with ASCII field names, so
// reject duplicate top-level keys before decoding it into a Dictionary.
private func hasUniqueFlatObjectKeys(_ data: Data) -> Bool {
    let bytes = [UInt8](data)
    var depth = 0
    var keys = Set<String>()
    var index = 0
    while index < bytes.count {
        let byte = bytes[index]
        if byte == 0x7b { depth += 1; index += 1; continue } // {
        if byte == 0x7d { depth -= 1; if depth < 0 { return false }; index += 1; continue } // }
        if byte != 0x22 { index += 1; continue } // "
        let start = index
        index += 1
        var escaped = false
        while index < bytes.count {
            let item = bytes[index]
            if escaped { escaped = false; index += 1; continue }
            if item == 0x5c { escaped = true; index += 1; continue } // \\
            if item == 0x22 { break }
            index += 1
        }
        guard index < bytes.count else { return false }
        let end = index
        index += 1
        var lookahead = index
        while lookahead < bytes.count && [0x20, 0x09, 0x0a, 0x0d].contains(bytes[lookahead]) { lookahead += 1 }
        if depth == 1 && lookahead < bytes.count && bytes[lookahead] == 0x3a { // :
            let interior = bytes[(start + 1)..<end]
            guard !interior.contains(0x5c), let key = String(bytes: interior, encoding: .utf8), keys.insert(key).inserted else {
                return false
            }
        }
    }
    return depth == 0
}

private func readRequest(_ path: String) throws -> Object {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { throw ReceiptError.unsafeInput }
    defer { _ = close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          info.st_nlink == 1, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o600,
          info.st_size >= 0, info.st_size <= 2 * 1024 * 1024 else { throw ReceiptError.unsafeInput }
    var bytes = Data()
    var buffer = [UInt8](repeating: 0, count: 65536)
    while true {
        let count = read(fd, &buffer, buffer.count)
        if count == 0 { break }
        guard count > 0, bytes.count + count <= 2 * 1024 * 1024 else { throw ReceiptError.unsafeInput }
        bytes.append(contentsOf: buffer.prefix(count))
    }
    guard hasUniqueFlatObjectKeys(bytes),
          let raw = try JSONSerialization.jsonObject(with: bytes) as? Object else { throw ReceiptError.invalidRequest }
    return raw
}

private func receipt(for request: Request) -> Object {
    var blocker = "source-unreviewed"
    if request.approvedBoundary && request.sourceReviewed {
        if !request.moduleMatched { blocker = "pinned-module-unavailable" }
        else if !request.effectiveSettingsProven { blocker = "effective-settings-unavailable" }
        else if !request.normalExitStatusObservable { blocker = "normal-app-exit-status-unavailable" }
        else { blocker = "native-adapter-not-built" }
    }
    return [
        "schema": 1,
        "provenance": "offline-synthetic",
        "scope": request.scope,
        "outcome": "no-go",
        "blocker": blocker,
        "activity": ["native_calls": 0, "launches": 0, "key_events": 0, "captures": 0],
        "focus": "unknown",
        "window_capture": "not-run",
        "app_terminal": "not-observed",
        "acceptance_eligible": false,
    ]
}

private func writeExclusive(_ object: Object, to path: String) throws {
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    guard data.count <= 2 * 1024 * 1024 else { throw ReceiptError.writeFailed }
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
    guard fd >= 0 else { throw ReceiptError.writeFailed }
    var success = false
    defer {
        _ = fsync(fd)
        _ = close(fd)
        if !success { _ = unlink(path) }
    }
    try data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { throw ReceiptError.writeFailed }
        var offset = 0
        while offset < data.count {
            let count = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
            guard count > 0 else { throw ReceiptError.writeFailed }
            offset += count
        }
    }
    success = true
}

private func main() -> Int32 {
    let args = Array(CommandLine.arguments.dropFirst())
    guard args.count == 4, args[0] == "--reduce-request", args[2] == "--receipt" else {
        fputs("FAIL pid-harness:arguments\n", stderr)
        return 2
    }
    do {
        let request = try Request(readRequest(args[1]))
        try writeExclusive(receipt(for: request), to: args[3])
        print("PASS pid-receipt")
        return 0
    } catch {
        fputs("FAIL pid-harness:invalid-or-unsafe-input\n", stderr)
        return 1
    }
}

exit(main())
