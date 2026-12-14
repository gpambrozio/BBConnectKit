import Foundation

/// A query string read the way bb's server reads one: as
/// `application/x-www-form-urlencoded`, which is what JavaScript's
/// `URLSearchParams` implements. Written out here, apart from Foundation's
/// `URLComponents`, because the two disagree about `+`: form decoding takes
/// it for a space.
enum FormQuery {
    /// Names and values that an encoder can get wrong.
    static let awkwardItems = [
        URLQueryItem(name: "q", value: "C++"),
        URLQueryItem(name: "a+b", value: "1 + 1 = 2"),
        URLQueryItem(name: "amp", value: "x&y=z"),
        URLQueryItem(name: "space", value: "a b"),
        URLQueryItem(name: "percent", value: "100%+"),
        URLQueryItem(name: "é", value: "+é+"),
        URLQueryItem(name: "empty", value: ""),
    ]

    /// The items of `query`: split at `&`, then at the first `=`, a `+`
    /// read as a space, then percent-decoded.
    static func parse(_ query: String) -> [URLQueryItem] {
        query.split(separator: "&").map { pair in
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            func decode(_ text: Substring) -> String {
                text.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String(text)
            }
            return URLQueryItem(name: decode(parts[0]), value: parts.count > 1 ? decode(parts[1]) : nil)
        }
    }
}
