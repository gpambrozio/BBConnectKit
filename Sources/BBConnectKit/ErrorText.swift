import Foundation

/// An error that carries the sentence an app should show for it.
///
/// Every error BBConnectKit's own operations throw conforms (pairing,
/// sessions, health, device sign-in, the Keychain stores), and its
/// ``message`` is written to be shown to the person using the app: it says
/// what went wrong and what to do next, and never contains a credential, a
/// token, a cookie's value, a code, or a server's raw answer.
///
/// Not every error that comes out of the kit is one of these. A request you
/// send yourself through an ``HTTPClient`` throws the transport's own error
/// (a `URLError` from ``URLSessionHTTPClient``), and a store of your own
/// throws yours, so a `catch` for `MessageError` alone misses them.
/// ``errorText(_:)`` gives a sentence for any error, in that error's own
/// words.
///
/// `MessageError` refines `LocalizedError`, and ``message`` is its
/// `errorDescription`, so `error.localizedDescription` is the same sentence.
/// Your own error types can conform too; ``errorText(_:)`` then words them
/// the same way.
public protocol MessageError: LocalizedError {
    /// The sentence to show for this error.
    var message: String { get }
}

public extension MessageError {
    /// ``message``, so `localizedDescription` is the sentence to show
    /// instead of Foundation's "The operation couldn’t be completed".
    var errorDescription: String? { message }
}

/// The sentence to show for any thrown value, in that value's own words.
///
/// Use it for errors whose words you trust: the kit's, the system's, your
/// own. An error from code that was handed a secret can quote it: a
/// transport of your own was given the request, and a store the pairing or
/// the sign-in. Show such an error by a name and a code you choose, not by
/// its text.
///
/// A ``MessageError``'s ``MessageError/message``; a Cocoa, POSIX or URL
/// loading error's `localizedDescription`; and `String(describing:)` for
/// anything else, which for a Swift error names its case rather than
/// Foundation's "The operation couldn’t be completed".
public func errorText(_ error: any Error) -> String {
    if let error = error as? any MessageError { return error.message }
    let nsError = error as NSError
    if nsError.domain == NSCocoaErrorDomain || nsError.domain == NSPOSIXErrorDomain || nsError.domain == NSURLErrorDomain {
        return nsError.localizedDescription
    }
    return String(describing: error)
}
