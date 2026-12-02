// From bb-menubar's Server/APIModels.swift (gpambrozio/bb-menubar at 6775bdf), the part
// ConnectHealth needs.

import Foundation

/// A decoding failure named by the field it is about, from `depth` keys down,
/// without the decoded data. Any other error is `errorText`'s.
func failureText(_ error: any Error, below depth: Int) -> String {
    guard let error = error as? DecodingError else { return errorText(error) }
    switch error {
    case .keyNotFound(let key, let context):
        return "missing \(fieldPath(context.codingPath.dropFirst(depth) + [key]))"
    case .typeMismatch(_, let context), .valueNotFound(_, let context), .dataCorrupted(let context):
        let path = context.codingPath.dropFirst(depth)
        return path.isEmpty ? context.debugDescription : "\(fieldPath(path)): \(context.debugDescription)"
    @unknown default:
        return errorText(error)
    }
}

private func fieldPath(_ keys: some Collection<any CodingKey>) -> String {
    keys.map { key in key.intValue.map { "[\($0)]" } ?? key.stringValue }.joined(separator: ".")
}
