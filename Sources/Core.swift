import Foundation

/// Swift wrapper over the Rizin C bridge. One open file at a time. Every call
/// blocks (rizin runs on the calling thread), so use `run`/`cmd` off the main
/// actor. Rizin needs no JIT for static analysis, so this works on an ordinary
/// sideload; only live debugging (not in this version) would need more.
final class Rizin {
    private var core: UnsafeMutableRawPointer?
    let path: String

    private init(core: UnsafeMutableRawPointer, path: String) {
        self.core = core
        self.path = path
    }

    static var version: String {
        guard let p = sr_version() else { return "?" }
        defer { sr_free(p) }
        return String(cString: p)
    }

    /// Opens a file. Returns a ready Rizin, or throws with rizin's message.
    static func open(path: String, dataPrefix: String?) throws -> Rizin {
        guard let core = sr_new() else {
            throw RizinError("couldn't start the analysis core")
        }
        let err: UnsafeMutablePointer<CChar>? = path.withCString { p in
            if let pfx = dataPrefix {
                return pfx.withCString { sr_open(core, p, $0) }
            }
            return sr_open(core, p, nil)
        }
        if let err {
            defer { sr_free(err) }
            sr_close(core)
            throw RizinError(String(cString: err))
        }
        return Rizin(core: core, path: path)
    }

    /// Runs a rizin command, returning its raw text output.
    @discardableResult
    func cmd(_ command: String) -> String {
        guard let core else { return "" }
        guard let out = command.withCString({ sr_cmd(core, $0) }) else { return "" }
        defer { sr_free(out) }
        return String(cString: out)
    }

    /// Runs a command whose output is JSON and decodes it.
    func json<T: Decodable>(_ command: String, as type: T.Type) -> T? {
        let text = cmd(command)
        guard let data = text.data(using: .utf8), !data.isEmpty else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }

    func close() {
        if let core { sr_close(core) }
        core = nil
    }

    deinit { close() }
}

struct RizinError: LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { message }
}
