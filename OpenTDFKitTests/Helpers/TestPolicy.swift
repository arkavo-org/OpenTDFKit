import Foundation

/// A policy with a valid lowercase Policy ID, for tests that need a manifest
/// policy a decryptor or KAS accepts.
enum TestPolicy {
    static let id = "0f8fad5b-d9cb-469f-a165-70867728950e"
    static let json = Data(#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
    static let base64 = json.base64EncodedString()
}
