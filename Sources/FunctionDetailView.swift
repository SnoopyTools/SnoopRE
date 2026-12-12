import SwiftUI

struct FunctionDetailView: View {
    @EnvironmentObject var model: AppModel
    let function: RzFunction

    enum Mode: String, CaseIterable { case disasm = "Disassembly", blocks = "Blocks" }
    @State private var mode: Mode = .disasm
    @State private var ops: [RzOp] = []
    @State private var blocks: [RzGraphBlock] = []
    @State private var loading = true

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $mode) {
                ForEach(Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).padding(.horizontal).padding(.top, 6)

            if loading {
                Spacer(); ProgressView("Disassembling…"); Spacer()
            } else if mode == .disasm {
                DisasmList(ops: ops)
            } else {
                BlocksView(blocks: blocks)
            }
        }
        .navigationTitle(function.name)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            async let o = model.disassemble(function: function)
            async let b = model.graph(function: function)
            ops = await o
            blocks = await b
            loading = false
        }
    }
}

struct DisasmList: View {
    let ops: [RzOp]
    var body: some View {
        List(ops) { op in
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(op.offset.hex)
                    .font(Theme.monoSmall).foregroundStyle(.secondary)
                    .frame(width: 96, alignment: .leading)
                Text(op.text)
                    .font(Theme.monoSmall)
                    .foregroundStyle(color(for: op))
                    .textSelection(.enabled)
            }
            .listRowInsets(EdgeInsets(top: 2, leading: 12, bottom: 2, trailing: 8))
        }
        .listStyle(.plain)
    }

    private func color(for op: RzOp) -> Color {
        switch op.type {
        case "call": return Theme.accent
        case "jmp", "cjmp", "ujmp": return .orange
        case "ret", "trap": return .pink
        case "mov", "lea": return .primary
        default: return .primary
        }
    }
}

/// A readable control-flow view: each basic block as a card, with its outgoing
/// jump/fail targets labelled. Tap a target to jump to that block.
struct BlocksView: View {
    let blocks: [RzGraphBlock]
    @Namespace private var ns

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(spacing: 14) {
                    ForEach(blocks) { b in
                        VStack(alignment: .leading, spacing: 0) {
                            Text(b.offset.hex)
                                .font(Theme.monoSmall.bold())
                                .foregroundStyle(Theme.accent)
                                .padding(.bottom, 4)
                            ForEach(b.ops ?? []) { op in
                                Text(op.text).font(Theme.monoSmall)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            HStack(spacing: 16) {
                                if let j = b.jump { edge("→ \(j.hex)", .green, j, proxy) }
                                if let f = b.fail { edge("✕ \(f.hex)", .red, f, proxy) }
                            }
                            .padding(.top, 6)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemBackground),
                                    in: RoundedRectangle(cornerRadius: 12))
                        .id(b.offset)
                    }
                }
                .padding()
            }
        }
    }

    private func edge(_ label: String, _ color: Color, _ target: UInt64, _ proxy: ScrollViewProxy) -> some View {
        Button {
            withAnimation { proxy.scrollTo(target, anchor: .top) }
        } label: {
            Text(label).font(.caption2.bold()).foregroundStyle(color)
        }
    }
}
