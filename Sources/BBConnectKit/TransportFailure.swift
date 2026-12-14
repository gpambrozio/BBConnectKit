import Foundation

/// What to say about a request that got no answer.
///
/// The text is built from the kind of failure alone — its error domain and
/// code, or its type's name — and never from the failure's own words. A
/// transport, an app's own included, may quote the request it was sending in
/// its error, and a request carries a credential or a token, a proof, and
/// whatever the caller put in its path, query and body. Scrubbing known
/// secrets out of such text misses the ones the kit does not know about and
/// any re-encoding of the ones it does, so the text is not used at all.
func transportFailureText(_ error: any Error) -> String {
    if error is CancellationError { return "The request was cancelled." }
    let nsError = error as NSError
    switch nsError.domain {
    case NSURLErrorDomain:
        return urlLoadingFailureText(URLError.Code(rawValue: nsError.code))
    case NSPOSIXErrorDomain:
        guard let code = Int32(exactly: nsError.code), let reason = strerror(code) else {
            return "The connection failed (POSIX error \(nsError.code))."
        }
        return "The connection failed: \(String(cString: reason))."
    default:
        return "The request failed (\(String(describing: type(of: error))), code \(nsError.code))."
    }
}

/// A sentence for a URL loading error's code. Written here because
/// Foundation's own sentence lives in the error's `userInfo`, which whoever
/// made the error controls.
private func urlLoadingFailureText(_ code: URLError.Code) -> String {
    switch code {
    case .timedOut:
        "The request timed out."
    case .cannotFindHost, .dnsLookupFailed:
        "A server with that name could not be found."
    case .cannotConnectToHost:
        "Could not connect to the server."
    case .networkConnectionLost:
        "The network connection was lost."
    case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff:
        "This device is not connected to the internet."
    case .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
         .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid, .clientCertificateRejected,
         .clientCertificateRequired:
        "A secure connection to the server could not be made."
    case .appTransportSecurityRequiresSecureConnection:
        "App Transport Security does not allow this app to reach the server over plain HTTP."
    case .cancelled:
        "The request was cancelled."
    case .badServerResponse, .cannotParseResponse, .zeroByteResource:
        "The server's answer was not an HTTP response."
    case .badURL, .unsupportedURL:
        "The server's address is not a usable URL."
    default:
        "The connection failed (URL loading error \(code.rawValue))."
    }
}
