// The Swift server sketch over the C library: the client of the sketch reads
// a LibraryServer through a transport that hands each request to
// lantern_server_handle() in the process, with no socket in between.
import CLantern
import Foundation
import XCTest

@testable import Lantern

/// A transport that is the server: the request is parsed already, as an HTTP server would.
final class InProcess: Transport {
    let library: LibraryServer

    init(_ library: LibraryServer) {
        self.library = library
    }

    func send(method: String, url: String, headers: [(String, String)], body: Data) throws -> HTTPResponse {
        let parts = try XCTUnwrap(URLComponents(string: url))
        let target = parts.percentEncodedPath + (parts.percentEncodedQuery.map { "?" + $0 } ?? "")
        return try library.handle(method: method, target: target, headers: headers, body: body, scheme: "https")
    }
}

final class ServerTests: XCTestCase {
    private let uid = "0d9f4a7e-6b1c-4c5e-9a3d-2f8b7e1c4a60"
    private let frostline = Data((0..<5000).map { UInt8(($0 * 7) % 251) })

    private func makeLibrary() throws -> LibraryServer {
        var update = ServedApp(platform: "switch", titleId: "0100ABCD00010000", appId: "0100ABCD00010800",
                               versionCode: 131072, versionName: "1.1.0", name: "Frostline Tales",
                               bytes: Data(repeating: 9, count: 64))
        update.type = "update"
        var pocket = ServedApp(platform: "android", titleId: "dev.example.pocket", appId: "dev.example.pocket",
                               versionCode: 3, versionName: "0.3", name: "Pocket Tales", bytes: Data(count: 10))
        pocket.format = "apk"
        return try LibraryServer(uid: uid, name: "Swift example shelf", apps: [
            ServedApp(platform: "switch", titleId: "0100ABCD00010000", appId: "0100ABCD00010000", versionCode: 65536,
                      versionName: "1.0.0", name: "Frostline Tales", bytes: frostline),
            update, pocket,
        ])
    }

    func testTheClientReadsTheServer() throws {
        let library = try makeLibrary()
        let client = try Client(origin: "https://shelf.example.org", userAgent: "LanternSwift/0.5",
                                platform: "switch", transport: InProcess(library))
        let shake = try XCTUnwrap(client.handshake())
        XCTAssertEqual(shake.uid, uid)
        XCTAssertEqual(shake.name, "Swift example shelf")
        XCTAssertEqual(shake.base, "/api/lantern")
        var query = AppsQuery()
        query.platform = "switch"
        let page = try XCTUnwrap(client.apps(query))
        XCTAssertEqual(page.items.map(\.appId).sorted(), ["0100ABCD00010000", "0100ABCD00010800"])
        query.type = "update"
        let update = try XCTUnwrap(client.apps(query)).items
        XCTAssertEqual(update.map(\.versionCode), [131072])
    }

    func testAPackageComesWholeAndByRange() throws {
        let library = try makeLibrary()
        let listing = try library.handle(method: "GET", target: "/api/lantern/v1/apps?type=base&platform=switch",
                                         scheme: "https")
        let text = try XCTUnwrap(String(data: listing.body, encoding: .utf8))
        let match = try XCTUnwrap(text.range(of: #"/api/lantern/v1/files/[A-Za-z0-9._~-]+"#, options: .regularExpression))
        let file = String(text[match])
        let whole = try library.handle(method: "GET", target: file, scheme: "https")
        XCTAssertEqual(whole.status, 200)
        XCTAssertEqual(whole.body, frostline)
        let part = try library.handle(method: "GET", target: file, headers: [("Range", "bytes=100-199")], scheme: "https")
        XCTAssertEqual(part.status, 206)
        XCTAssertEqual(part.body, frostline.subdata(in: 100..<200))
    }

    func testAMissingRouteIsProblemJson() throws {
        let library = try makeLibrary()
        let missing = try library.handle(method: "GET", target: "/api/lantern/v1/nothing", scheme: "https")
        XCTAssertEqual(missing.status, 404)
        let type = missing.headers.first { $0.0.lowercased() == "content-type" }?.1 ?? ""
        XCTAssertTrue(type.hasPrefix("application/problem+json"), type)
    }

    func testABadUidIsAnError() {
        XCTAssertThrowsError(try LibraryServer(uid: "not-a-uid", name: "Bad", apps: [])) { error in
            XCTAssertEqual((error as? LanternError)?.status, lantern_status(LANTERN_ERROR_USAGE))
        }
    }
}
