import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    // Open file + analysis state
    @Published var rizin: Rizin?
    @Published var fileName = ""
    @Published var status = ""
    @Published var busy = false
    @Published var analyzed = false
    @Published var error: String?

    // Loaded data
    @Published var info: [(String, String)] = []
    @Published var functions: [RzFunction] = []
    @Published var strings: [RzString] = []
    @Published var symbols: [RzSymbol] = []
    @Published var imports: [RzImport] = []
    @Published var sections: [RzSection] = []

    // Library of imported binaries
    @Published var library: [URL] = []

    static let infoKeys = ["bintype", "arch", "bits", "class", "machine", "os",
                           "endian", "compiler", "lang", "static", "stripped",
                           "nx", "pic", "canary", "crypto", "baddr"]

    var binFolder: URL {
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Binaries", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Bundled rizin data files, if we ship them (not in this version).
    private var dataPrefix: String? {
        Bundle.main.url(forResource: "rizin-data", withExtension: nil)?.path
    }

    private func bg<T>(_ work: @escaping () -> T) async -> T {
        await Task.detached(priority: .userInitiated) { work() }.value
    }

    // MARK: - Opening

    func importFile(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let dest = binFolder.appendingPathComponent(url.lastPathComponent)
        do {
            if FileManager.default.fileExists(atPath: dest.path) {
                try FileManager.default.removeItem(at: dest)
            }
            try FileManager.default.copyItem(at: url, to: dest)
            refreshLibrary()
            open(dest)
        } catch {
            self.error = "Couldn't import: \(error.localizedDescription)"
        }
    }

    func refreshLibrary() {
        let urls = (try? FileManager.default.contentsOfDirectory(
            at: binFolder, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        library = urls.sorted {
            let a = (try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let b = (try? $1.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return a > b
        }
    }

    func delete(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
        refreshLibrary()
    }

    func open(_ url: URL) {
        closeCurrent()
        busy = true
        status = "Opening…"
        error = nil
        fileName = url.lastPathComponent
        let path = url.path
        let prefix = dataPrefix
        Task {
            do {
                let rz = try await Task.detached(priority: .userInitiated) {
                    try Rizin.open(path: path, dataPrefix: prefix)
                }.value
                self.rizin = rz
                await self.loadStatics()         // info/strings/symbols/sections: no analysis needed
                self.status = "Analyzing…"
                await self.bg { _ = rz.cmd("aaa") }
                self.analyzed = true
                await self.loadFunctions()
                self.status = "Ready"
                self.busy = false
            } catch {
                self.error = (error as? RizinError)?.message ?? error.localizedDescription
                self.status = ""
                self.busy = false
            }
        }
    }

    func closeCurrent() {
        rizin?.close()
        rizin = nil
        analyzed = false
        info = []; functions = []; strings = []; symbols = []; imports = []; sections = []
        consoleOutput = ""
    }

    // MARK: - Loading data

    private func loadStatics() async {
        guard let rz = rizin else { return }
        let (inf, strs, syms, imps, secs) = await bg {
            let infoJSON = rz.cmd("iIj")
            let strings = rz.json("izj", as: [RzString].self) ?? rz.json("izzj", as: [RzString].self) ?? []
            let symbols = rz.json("isj", as: [RzSymbol].self) ?? []
            let imports = rz.json("iij", as: [RzImport].self) ?? []
            let sections = rz.json("iSj", as: [RzSection].self) ?? []
            return (infoJSON, strings, symbols, imports, sections)
        }
        if let data = inf.data(using: .utf8),
           let dict = try? JSONDecoder().decode([String: InfoValue].self, from: data) {
            info = Self.infoKeys.compactMap { k in
                guard let v = dict[k] else { return nil }
                return (k, v.description)
            }
        }
        strings = strs
        symbols = syms
        imports = imps
        sections = secs
    }

    private func loadFunctions() async {
        guard let rz = rizin else { return }
        functions = await bg { rz.json("aflj", as: [RzFunction].self) ?? [] }
            .sorted { $0.offset < $1.offset }
    }

    // MARK: - Disassembly / graph (fetched on demand)

    func disassemble(function: RzFunction) async -> [RzOp] {
        guard let rz = rizin else { return [] }
        return await bg {
            if let f = rz.json("pdfj @ \(function.offset)", as: RzFuncDisasm.self) {
                return f.ops ?? []
            }
            return rz.json("pdj 128 @ \(function.offset)", as: [RzOp].self) ?? []
        }
    }

    func graph(function: RzFunction) async -> [RzGraphBlock] {
        guard let rz = rizin else { return [] }
        return await bg {
            (rz.json("agfj @ \(function.offset)", as: [RzGraph].self)?.first?.blocks) ?? []
        }
    }

    func hexdump(at addr: UInt64, length: Int = 512) async -> String {
        guard let rz = rizin else { return "" }
        return await bg { rz.cmd("px \(length) @ \(addr)") }
    }

    // MARK: - Console

    @Published var consoleInput = ""
    @Published var consoleOutput = ""

    func runConsole() {
        guard let rz = rizin else { return }
        let c = consoleInput
        guard !c.isEmpty else { return }
        Task {
            let out = await bg { rz.cmd(c) }
            consoleOutput = "> \(c)\n" + out + (consoleOutput.isEmpty ? "" : "\n" + consoleOutput)
            consoleInput = ""
        }
    }
}
