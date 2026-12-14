import Foundation

extension URLComponents {
    /// Sets the query to `items`, or to nothing when there are none, with a
    /// literal `+` in a name or a value sent as `%2B`.
    ///
    /// `URLComponents` leaves `+` as it is, which RFC 3986 allows. A server
    /// that reads the query as form data, as bb's does (JavaScript's
    /// `URLSearchParams`), takes a bare `+` for a space: `q=C++` would
    /// arrive as "C" and two spaces.
    mutating func setQuery(_ items: [URLQueryItem]) {
        queryItems = items.isEmpty ? nil : items
        percentEncodedQuery = percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
    }
}
