// A sketch of a Lantern server for Swift, over the C API: lantern_server_handle()
// is the whole server, with no HTTP stack of its own. The app's HTTP server
// (Network.framework's NWListener, Hummingbird, Vapor…) parses a request,
// hands it to `LibraryServer.handle(...)` and sends back what it answers.
// Safe to call from several threads, as an HTTP server's queues do.
import CLantern
import Foundation

/// One app the library serves (SPEC.md 6.1), with its package held in memory.
public struct ServedApp {
    public var platform: String
    public var titleId: String
    public var appId: String
    public var versionCode: UInt64
    public var versionName: String
    public var name: String
    public var bytes: Data
    public var type = "base"
    public var format = "nsp"
    /// A UTC time: 2026-10-10T12:00:00Z.
    public var added = "2026-01-01T00:00:00Z"

    public init(platform: String, titleId: String, appId: String, versionCode: UInt64, versionName: String,
                name: String, bytes: Data) {
        self.platform = platform
        self.titleId = titleId
        self.appId = appId
        self.versionCode = versionCode
        self.versionName = versionName
        self.name = name
        self.bytes = bytes
    }
}

/// What the library's callbacks read: the apps, as C strings that live as long as the library.
final class Shelf {
    final class Package {
        let app: ServedApp
        let sha256: [UInt8]
        let id: UnsafeMutablePointer<CChar>
        let fileName: UnsafeMutablePointer<CChar>
        var fields: [UnsafeMutablePointer<CChar>]

        init(_ app: ServedApp) {
            let digest = Lantern.sha256([UInt8](app.bytes))
            // What identifies a package makes its id: the same call, the same app
            let key = [app.platform, app.appId, String(app.versionCode), app.format].joined(separator: "\u{1f}") + "\u{1f}"
            let keyHex = Lantern.sha256([UInt8](key.utf8)).map { String(format: "%02x", $0) }.joined()
            let fileHex = digest.map { String(format: "%02x", $0) }.joined()
            self.app = app
            sha256 = digest
            id = strdup("a_" + String(keyHex.prefix(18)))!
            fileName = strdup("f_" + String(fileHex.prefix(24)))!
            fields = [app.platform, app.titleId, app.appId, app.type, app.versionName, app.name, app.format, app.added]
                .map { strdup($0)! }
        }

        deinit {
            free(id)
            free(fileName)
            fields.forEach { free($0) }
        }
    }

    let packages: [Package]

    init(_ apps: [ServedApp]) {
        packages = apps.map(Package.init)
    }
}

/// A lantern_server over a library of a few apps held in memory, anonymous and
/// public. Accounts, saves, events and the rest follow the same pattern.
public final class LibraryServer {
    private let shelf: Shelf
    private var random: OpaquePointer?
    private var clock: OpaquePointer?
    private var library: OpaquePointer?
    private var server: OpaquePointer?

    public init(uid: String, name: String, apps: [ServedApp], base: String = "/api/lantern",
                scheme: String = "https") throws {
        shelf = Shelf(apps)
        var error = newError()
        try check(lantern_random_create_system(nil, &random, &error), error)
        var clockCallbacks = lantern_clock_callbacks()
        clockCallbacks.struct_size = MemoryLayout<lantern_clock_callbacks>.size
        clockCallbacks.unix_seconds = { _ in Int64(Date().timeIntervalSince1970) }
        // Every stored property is set: a throw below runs deinit, which frees what was made
        try check(lantern_clock_create(&clockCallbacks, nil, &clock, &error), error)

        var callbacks = lantern_library_callbacks()
        callbacks.struct_size = MemoryLayout<lantern_library_callbacks>.size
        callbacks.user = Unmanaged.passUnretained(shelf).toOpaque()
        callbacks.platforms = { user, sink, _ in
            let shelf = Unmanaged<Shelf>.fromOpaque(user!).takeUnretainedValue()
            var seen = Set<String>()
            for package in shelf.packages where seen.insert(package.app.platform).inserted {
                let status = package.app.platform.withCString { lantern_platform_sink_add(sink, $0) }
                if status < 0 { return status }
            }
            return lantern_status(LANTERN_OK)
        }
        // The server applies the filter itself: every app is given
        callbacks.apps = { user, _, sink, _ in
            let shelf = Unmanaged<Shelf>.fromOpaque(user!).takeUnretainedValue()
            for package in shelf.packages {
                var entry = lantern_app_entry()
                entry.struct_size = MemoryLayout<lantern_app_entry>.size
                entry.id = UnsafePointer(package.id)
                entry.platform = UnsafePointer(package.fields[0])
                entry.title_id = UnsafePointer(package.fields[1])
                entry.app_id = UnsafePointer(package.fields[2])
                entry.type = UnsafePointer(package.fields[3])
                entry.version_code = package.app.versionCode
                entry.version_name = UnsafePointer(package.fields[4])
                entry.name = UnsafePointer(package.fields[5])
                entry.size = UInt64(package.app.bytes.count)
                entry.format = UnsafePointer(package.fields[6])
                withUnsafeMutableBytes(of: &entry.sha256) { $0.copyBytes(from: package.sha256) }
                entry.added = UnsafePointer(package.fields[7])
                entry.file_name = UnsafePointer(package.fileName)
                let status = lantern_app_sink_add(sink, &entry)
                if status < 0 { return status }
            }
            return lantern_status(LANTERN_OK)
        }
        callbacks.file = { user, name, sink, _ in
            let shelf = Unmanaged<Shelf>.fromOpaque(user!).takeUnretainedValue()
            let wanted = string(name)
            // Nothing under that name: not set, a 404
            guard let package = shelf.packages.first(where: { String(cString: $0.fileName) == wanted }) else {
                return lantern_status(LANTERN_OK)
            }
            var info = lantern_file_info()
            info.struct_size = MemoryLayout<lantern_file_info>.size
            info.size = UInt64(package.app.bytes.count)
            withUnsafeMutableBytes(of: &info.sha256) { $0.copyBytes(from: package.sha256) }
            var reader = lantern_file_reader_callbacks()
            reader.struct_size = MemoryLayout<lantern_file_reader_callbacks>.size
            reader.user = Unmanaged.passUnretained(package).toOpaque()
            reader.read = { user, offset, out, size, read, _ in
                let package = Unmanaged<Shelf.Package>.fromOpaque(user!).takeUnretainedValue()
                let bytes = package.app.bytes
                let start = min(Int(offset), bytes.count)
                let count = min(size, bytes.count - start)
                if count > 0 { bytes.copyBytes(to: out!, from: start..<(start + count)) }
                read!.pointee = count
                return lantern_status(LANTERN_OK)
            }
            return lantern_file_sink_set(sink, &info, &reader)
        }
        try check(lantern_library_create(&callbacks, nil, &library, &error), error)

        let status: lantern_status = withCStrings([uid, name, base, scheme, "lantern-sdk Swift example", "0.1"]) { texts in
            var options = lantern_server_options()
            options.struct_size = MemoryLayout<lantern_server_options>.size
            options.uid = texts[0]
            options.name = texts[1]
            options.base = texts[2]
            options.scheme = texts[3]
            options.software_name = texts[4]
            options.software_version = texts[5]
            // The server copies what it keeps of the options
            return lantern_server_create(&options, library, random, clock, nil, &server, &error)
        }
        try check(status, error)
    }

    deinit {
        // The server first: it borrows the library, the random and the clock
        lantern_server_free(server)
        lantern_library_free(library)
        lantern_clock_free(clock)
        lantern_random_free(random)
    }

    /// lantern_server_handle(): the answer to a request as the HTTP server parsed it. `target` is the path and
    /// the query as sent. A file's bytes are read whole into the body (right for packages held in memory; a
    /// console sends the head, then lantern_server_response_read_file() by pieces, as examples/demo_server.c).
    public func handle(method: String, target: String, headers: [(String, String)] = [], body: Data = Data(),
                       scheme: String = "", remote: String = "") throws -> HTTPResponse {
        var error = newError()
        var response: OpaquePointer?
        let texts = [method, target, scheme, remote] + headers.flatMap { [$0.0, $0.1] }
        let status: lantern_status = withCStrings(texts) { c in
            var lines: [lantern_header] = []
            for index in 0..<headers.count {
                let name = c[4 + 2 * index]!
                let value = c[5 + 2 * index]!
                lines.append(lantern_header(name: lantern_str(data: name, size: strlen(name)),
                                            value: lantern_str(data: value, size: strlen(value))))
            }
            return body.withUnsafeBytes { raw in
                lines.withUnsafeBufferPointer { headerLines in
                    var request = lantern_server_request()
                    request.struct_size = MemoryLayout<lantern_server_request>.size
                    request.method = lantern_str(data: c[0], size: strlen(c[0]!))
                    request.target = lantern_str(data: c[1], size: strlen(c[1]!))
                    request.scheme = lantern_str(data: c[2], size: strlen(c[2]!))
                    request.remote = lantern_str(data: c[3], size: strlen(c[3]!))
                    request.headers = headerLines.baseAddress
                    request.header_count = headerLines.count
                    request.body = raw.bindMemory(to: UInt8.self).baseAddress
                    request.body_size = raw.count
                    return lantern_server_handle(server, &request, &response, &error)
                }
            }
        }
        try check(status, error)
        defer { lantern_server_response_free(response) }

        var lines: [(String, String)] = []
        for index in 0..<lantern_server_response_header_count(response) {
            let line = lantern_server_response_header(response, index)
            lines.append((string(line.name), string(line.value)))
        }
        var length: UInt64 = 0
        var answer = Data()
        if lantern_server_response_file(response, &length) {
            var chunk = [UInt8](repeating: 0, count: 65536)
            var position: UInt64 = 0
            while position < length {
                var read = 0
                let status = lantern_server_response_read_file(response, position, &chunk, chunk.count, &read, nil)
                if status < 0 || read == 0 { break }
                answer.append(contentsOf: chunk[0..<read])
                position += UInt64(read)
            }
        } else {
            let held = lantern_server_response_body(response)
            if held.size > 0 { answer = Data(bytes: held.data, count: held.size) }
        }
        return HTTPResponse(status: Int(lantern_server_response_status(response)), headers: lines, body: answer)
    }

    /// lantern_server_shutdown(): ends the streams and the held long polls; call it before closing the connections.
    public func shutdown() {
        lantern_server_shutdown(server)
    }
}
