import Foundation

// Decoders for the rizin JSON command outputs the UI uses. Most fields are
// optional because rizin omits them depending on the binary and format.

/// A scalar that may come back as string, int, or bool (used for `iIj`).
enum InfoValue: Decodable, CustomStringConvertible {
    case string(String), int(Int), double(Double), bool(Bool), none

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .none }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let i = try? c.decode(Int.self) { self = .int(i) }
        else if let d = try? c.decode(Double.self) { self = .double(d) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else { self = .none }
    }

    var description: String {
        switch self {
        case .string(let s): return s
        case .int(let i): return String(i)
        case .double(let d): return String(d)
        case .bool(let b): return b ? "yes" : "no"
        case .none: return "-"
        }
    }
}

struct RzFunction: Decodable, Identifiable, Hashable {
    let offset: UInt64
    let name: String
    let size: UInt64?
    let nbbs: Int?
    let ninstrs: Int?
    var id: UInt64 { offset }
}

struct RzString: Decodable, Identifiable, Hashable {
    let vaddr: UInt64
    let length: Int?
    let section: String?
    let type: String?
    let string: String
    var id: UInt64 { vaddr }
}

struct RzSymbol: Decodable, Identifiable, Hashable {
    let name: String
    let vaddr: UInt64
    let type: String?
    let bind: String?
    let is_imported: Bool?
    var id: String { "\(vaddr)-\(name)" }
}

struct RzImport: Decodable, Identifiable, Hashable {
    let name: String
    let libname: String?
    let type: String?
    let ordinal: Int?
    var id: String { "\(ordinal ?? 0)-\(name)" }
}

struct RzSection: Decodable, Identifiable, Hashable {
    let name: String
    let size: UInt64?
    let vsize: UInt64?
    let vaddr: UInt64?
    let paddr: UInt64?
    let perm: String?
    var id: String { "\(vaddr ?? paddr ?? 0)-\(name)" }
}

struct RzOp: Decodable, Identifiable, Hashable {
    let offset: UInt64
    let opcode: String?   // raw mnemonic + operands
    let disasm: String?   // flag-resolved form
    let bytes: String?
    let type: String?
    let size: Int?
    var id: UInt64 { offset }
    var text: String { disasm ?? opcode ?? "" }
}

/// `pdfj` result: a function's instructions.
struct RzFuncDisasm: Decodable {
    let name: String?
    let addr: UInt64?
    let ops: [RzOp]?
}

/// `agfj` result element: one function's control-flow graph.
struct RzGraphBlock: Decodable, Identifiable, Hashable {
    let offset: UInt64
    let size: UInt64?
    let jump: UInt64?
    let fail: UInt64?
    let ops: [RzOp]?
    var id: UInt64 { offset }
}

struct RzGraph: Decodable {
    let name: String?
    let blocks: [RzGraphBlock]?
}

extension UInt64 {
    var hex: String { "0x" + String(self, radix: 16) }
}
