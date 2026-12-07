import Foundation

// MARK: - TDFPolicyID

/// A TDF's Policy ID: the `uuid` member of its policy JSON, which names the
/// protected item everywhere (takedown, reports, catalog, logs, key release).
///
/// The form is a hyphenated UUID: 36 ASCII characters, `-` at offsets 8, 13,
/// 18 and 23, hex digits elsewhere. This type reads either case and keeps the
/// lowercase form, so every comparison is on lowercase text. The 32-digit,
/// braced and `urn:uuid:` forms some UUID parsers accept are refused.
///
/// OpenTDFKit writes only this form, in lowercase (`TDFPolicy(json:)` refuses
/// anything else), but reads any TDF: nothing in its read, decrypt or rewrap
/// paths requires a Policy ID. A server or app that names or matches
/// protected items by Policy ID should read it with
/// `TDFEncryptionInformation.policyID` or `init(policyBase64:)` and refuse a
/// TDF that has none.
public struct TDFPolicyID: Hashable, Sendable, CustomStringConvertible {
    /// The lowercase hyphenated form.
    public let rawValue: String

    /// A new random (version 4) Policy ID.
    public init() {
        rawValue = UUID().uuidString.lowercased()
    }

    /// Reads a Policy ID in either case.
    /// - Returns: `nil` unless `text` is a hyphenated 8-4-4-4-12 UUID.
    public init?(_ text: String) {
        guard Self.hasShape(text, allowingUppercase: true) else {
            return nil
        }
        rawValue = text.lowercased()
    }

    /// Whether `text` is a Policy ID as writers emit it: a hyphenated
    /// 8-4-4-4-12 UUID in lowercase.
    public static func isCanonical(_ text: String) -> Bool {
        hasShape(text, allowingUppercase: false)
    }

    public var description: String {
        rawValue
    }

    /// Checks bytes against ASCII ranges, so no other Unicode digit or letter
    /// passes.
    private static func hasShape(_ text: String, allowingUppercase: Bool) -> Bool {
        let bytes = text.utf8
        guard bytes.count == 36 else {
            return false
        }
        for (offset, byte) in bytes.enumerated() {
            switch (offset, byte) {
            case (8, UInt8(ascii: "-")), (13, UInt8(ascii: "-")), (18, UInt8(ascii: "-")), (23, UInt8(ascii: "-")):
                continue
            case (8, _), (13, _), (18, _), (23, _):
                return false
            case (_, UInt8(ascii: "0") ... UInt8(ascii: "9")), (_, UInt8(ascii: "a") ... UInt8(ascii: "f")):
                continue
            case (_, UInt8(ascii: "A") ... UInt8(ascii: "F")) where allowingUppercase:
                continue
            default:
                return false
            }
        }
        return true
    }
}

// MARK: - Reading a policy's Policy ID

public extension TDFPolicyID {
    /// Reads the Policy ID of a policy's JSON, in either case. The bytes are
    /// only read, never re-serialized.
    /// - Throws: `TDFPolicyError.invalidJSON` when `policyJSON` is not a JSON
    ///   object, repeats a member name in any object, or has another member
    ///   named `uuid` in another case, `.missingUUID` when it
    ///   has no `uuid`, `.invalidUUID` when `uuid` is not a string holding a
    ///   hyphenated 8-4-4-4-12 UUID.
    init(policyJSON: Data) throws {
        let uuid = try Self.uuidMember(of: policyJSON)
        guard let policyID = TDFPolicyID(uuid) else {
            throw TDFPolicyError.invalidUUID
        }
        self = policyID
    }

    /// Reads the Policy ID of a manifest's `encryptionInformation.policy`
    /// (base64 of the policy JSON), in either case.
    /// - Throws: `TDFPolicyError.invalidJSON` when `policyBase64` is not
    ///   standard base64, otherwise as `init(policyJSON:)`.
    init(policyBase64: String) throws {
        guard let policyJSON = Data(base64Encoded: policyBase64) else {
            throw TDFPolicyError.invalidJSON
        }
        try self.init(policyJSON: policyJSON)
    }

    /// Whether `name` is `uuid` with any of its letters in either ASCII case.
    private static func isUUIDIgnoringASCIICase(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        return bytes.count == 4 && zip(bytes, "uuid".utf8).allSatisfy { $0 | 0x20 == $1 }
    }

    /// The `uuid` member of a policy JSON object, as text.
    internal static func uuidMember(of policyJSON: Data) throws -> String {
        guard !StrictJSON.hasDuplicateMembers(policyJSON),
              let object = try? JSONSerialization.jsonObject(with: policyJSON) as? [String: Any],
              !object.keys.contains(where: { $0 != "uuid" && isUUIDIgnoringASCIICase($0) })
        else {
            throw TDFPolicyError.invalidJSON
        }
        guard let member = object["uuid"] else {
            throw TDFPolicyError.missingUUID
        }
        guard let uuid = member as? String else {
            throw TDFPolicyError.invalidUUID
        }
        return uuid
    }
}

public extension TDFEncryptionInformation {
    /// The Policy ID of this manifest's `policy`, lowercase, read when you ask
    /// for it; decrypting does not.
    /// - Throws: `TDFPolicyError` when the policy is not base64 of a JSON
    ///   object whose `uuid` is a hyphenated UUID (see
    ///   `TDFPolicyID.init(policyJSON:)`).
    var policyID: TDFPolicyID {
        get throws {
            try TDFPolicyID(policyBase64: policy)
        }
    }
}
