import SwiftUI
import UniformTypeIdentifiers

enum Theme {
    static let accent = Color(red: 0.20, green: 0.78, blue: 0.62)
    static let accent2 = Color(red: 0.16, green: 0.55, blue: 0.78)
    static let gradient = LinearGradient(colors: [accent, accent2], startPoint: .topLeading, endPoint: .bottomTrailing)
    static let mono = Font.system(.callout, design: .monospaced)
    static let monoSmall = Font.system(.caption, design: .monospaced)
}

/// Simple empty-state placeholder (ContentUnavailableView is iOS 17+).
struct EmptyNote: View {
    let title: String
    let systemImage: String
    init(_ title: String, systemImage: String) { self.title = title; self.systemImage = systemImage }
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: systemImage).font(.system(size: 44)).foregroundStyle(.secondary)
            Text(title).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct ContentView: View {
    @StateObject private var model = AppModel()

    var body: some View {
        Group {
            if model.rizin != nil || model.busy {
                BinaryView()
            } else {
                LibraryView()
            }
        }
        .tint(Theme.accent)
        .environmentObject(model)
        .task { model.refreshLibrary() }
    }
}

// MARK: - Library

struct LibraryView: View {
    @EnvironmentObject var model: AppModel
    @State private var importing = false

    var body: some View {
        NavigationStack {
            List {
                if let e = model.error {
                    Text(e).foregroundStyle(.red).font(.footnote)
                }
                Section {
                    Button { importing = true } label: {
                        Label("Open a binary…", systemImage: "plus.circle.fill")
                    }
                } footer: {
                    Text("Add a Mach-O, IPA payload binary, ELF, dylib or firmware dump. Files are copied into the app. Static analysis needs no JIT.")
                }
                if !model.library.isEmpty {
                    Section("Library") {
                        ForEach(model.library, id: \.self) { url in
                            Button { model.open(url) } label: {
                                HStack {
                                    Image(systemName: "doc.badge.gearshape")
                                        .foregroundStyle(Theme.accent)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(url.lastPathComponent).lineLimit(1).foregroundStyle(.primary)
                                        Text(size(url)).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .swipeActions { Button("Delete", role: .destructive) { model.delete(url) } }
                        }
                    }
                }
            }
            .navigationTitle("SnoopRE")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Text("rizin \(Rizin.version)").font(.caption2).foregroundStyle(.secondary)
                }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .item], allowsMultipleSelection: false) { result in
                if case .success(let urls) = result, let u = urls.first { model.importFile(u) }
            }
        }
    }

    private func size(_ url: URL) -> String {
        let n = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        return ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file)
    }
}

// MARK: - Open binary

struct BinaryView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            TabView {
                InfoTab().tabItem { Label("Info", systemImage: "info.circle") }
                FunctionsTab().tabItem { Label("Functions", systemImage: "function") }
                StringsTab().tabItem { Label("Strings", systemImage: "textformat") }
                SymbolsTab().tabItem { Label("Symbols", systemImage: "number") }
                ConsoleTab().tabItem { Label("Console", systemImage: "terminal") }
            }
            .navigationTitle(model.fileName)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Close") { model.closeCurrent() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    if model.busy { ProgressView() }
                }
            }
            .overlay {
                if model.busy && !model.analyzed {
                    VStack(spacing: 10) {
                        ProgressView()
                        Text(model.status).font(.footnote).foregroundStyle(.secondary)
                    }
                    .padding(20)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                }
            }
        }
    }
}

struct InfoTab: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        List {
            Section("Binary") {
                ForEach(model.info, id: \.0) { k, v in
                    HStack { Text(k).foregroundStyle(.secondary); Spacer(); Text(v).font(Theme.monoSmall) }
                }
            }
            Section("Contents") {
                counter("Functions", model.functions.count, model.analyzed ? nil : "analyzing…")
                counter("Strings", model.strings.count)
                counter("Symbols", model.symbols.count)
                counter("Imports", model.imports.count)
            }
            if !model.sections.isEmpty {
                Section("Sections") {
                    ForEach(model.sections) { s in
                        HStack {
                            Text(s.name).font(Theme.monoSmall).lineLimit(1)
                            Spacer()
                            Text(s.perm ?? "").font(Theme.monoSmall).foregroundStyle(.secondary)
                            Text((s.vaddr ?? 0).hex).font(Theme.monoSmall).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private func counter(_ label: String, _ n: Int, _ note: String? = nil) -> some View {
        HStack {
            Text(label)
            Spacer()
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
            Text("\(n)").foregroundStyle(.secondary)
        }
    }
}

struct FunctionsTab: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""

    var filtered: [RzFunction] {
        query.isEmpty ? model.functions
            : model.functions.filter { $0.name.localizedCaseInsensitiveContains(query) }
    }

    var body: some View {
        Group {
            if model.functions.isEmpty {
                EmptyNote(model.analyzed ? "No functions" : "Analyzing…", systemImage: "function")
            } else {
                List(filtered) { fn in
                    NavigationLink {
                        FunctionDetailView(function: fn)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(fn.name).font(Theme.monoSmall).lineLimit(1)
                            HStack(spacing: 10) {
                                Text(fn.offset.hex)
                                if let s = fn.size { Text("\(s) B") }
                                if let b = fn.nbbs { Text("\(b) blocks") }
                            }
                            .font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
                .searchable(text: $query, prompt: "Filter functions")
            }
        }
    }
}

struct StringsTab: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""
    var filtered: [RzString] {
        query.isEmpty ? model.strings
            : model.strings.filter { $0.string.localizedCaseInsensitiveContains(query) }
    }
    var body: some View {
        List(filtered) { s in
            VStack(alignment: .leading, spacing: 2) {
                Text(s.string).font(Theme.monoSmall).textSelection(.enabled).lineLimit(4)
                HStack(spacing: 10) {
                    Text(s.vaddr.hex)
                    if let sec = s.section { Text(sec) }
                }.font(.caption2).foregroundStyle(.secondary)
            }
        }
        .searchable(text: $query, prompt: "Filter strings")
        .overlay { if model.strings.isEmpty { EmptyNote("No strings", systemImage: "textformat") } }
    }
}

struct SymbolsTab: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""
    @State private var showImports = false

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $showImports) {
                Text("Symbols (\(model.symbols.count))").tag(false)
                Text("Imports (\(model.imports.count))").tag(true)
            }
            .pickerStyle(.segmented).padding(.horizontal)

            if showImports {
                List(model.imports.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) }) { i in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(i.name).font(Theme.monoSmall).lineLimit(1)
                        HStack(spacing: 8) {
                            if let l = i.libname, !l.isEmpty { Text(l) }
                            if let t = i.type { Text(t) }
                        }.font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .searchable(text: $query, prompt: "Filter imports")
            } else {
                List(model.symbols.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) }) { s in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(s.name).font(Theme.monoSmall).lineLimit(1)
                        HStack(spacing: 8) {
                            Text(s.vaddr.hex)
                            if let t = s.type { Text(t) }
                        }.font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .searchable(text: $query, prompt: "Filter symbols")
            }
        }
    }
}

struct ConsoleTab: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                Text(model.consoleOutput.isEmpty
                     ? "Run any rizin command. Try: afl, pdf @ main, iI, ii, iz~http"
                     : model.consoleOutput)
                    .font(Theme.monoSmall)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .foregroundStyle(model.consoleOutput.isEmpty ? .secondary : .primary)
                    .padding()
            }
            Divider()
            HStack {
                TextField("rizin command", text: $model.consoleInput)
                    .font(Theme.mono)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit { model.runConsole() }
                Button { model.runConsole() } label: { Image(systemName: "arrow.up.circle.fill").font(.title2) }
            }
            .padding(10)
            .background(Color(.secondarySystemBackground))
        }
    }
}
