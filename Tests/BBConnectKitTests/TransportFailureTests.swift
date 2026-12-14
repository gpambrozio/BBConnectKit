import Foundation
import Testing
@testable import BBConnectKit

/// What the kit says about a request that got no answer: the kind of
/// failure, in the kit's own words, and nothing the failure itself said.
struct TransportFailureTests {
    @Test("a URL loading failure is named by its code", arguments: [
        (URLError.Code.timedOut, "The request timed out."),
        (.cannotFindHost, "A server with that name could not be found."),
        (.dnsLookupFailed, "A server with that name could not be found."),
        (.cannotConnectToHost, "Could not connect to the server."),
        (.networkConnectionLost, "The network connection was lost."),
        (.notConnectedToInternet, "This device is not connected to the internet."),
        (.secureConnectionFailed, "A secure connection to the server could not be made."),
        (.serverCertificateUntrusted, "A secure connection to the server could not be made."),
        (.appTransportSecurityRequiresSecureConnection, "App Transport Security does not allow this app to reach the server over plain HTTP."),
        (.cancelled, "The request was cancelled."),
        (.badServerResponse, "The server's answer was not an HTTP response."),
        (.badURL, "The server's address is not a usable URL."),
        (.userAuthenticationRequired, "The connection failed (URL loading error -1013)."),
    ] as [(URLError.Code, String)])
    func urlLoadingFailures(code: URLError.Code, expected: String) {
        #expect(transportFailureText(URLError(code)) == expected)
        // Whoever made the error controls its userInfo; none of it is used.
        let dressed = URLError(code, userInfo: [
            NSLocalizedDescriptionKey: "LEAK", NSLocalizedFailureReasonErrorKey: "LEAK",
            NSURLErrorFailingURLStringErrorKey: "https://example.test/?token=LEAK",
        ])
        #expect(transportFailureText(dressed) == expected)
        #expect(transportFailureText(NSError(domain: NSURLErrorDomain, code: code.rawValue, userInfo: [NSLocalizedDescriptionKey: "LEAK"])) == expected)
    }

    @Test("a POSIX failure is named by the system's words for its code")
    func posixFailures() {
        let refused = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED), userInfo: [NSLocalizedDescriptionKey: "LEAK"])
        #expect(transportFailureText(refused) == "The connection failed: Connection refused.")
        #expect(transportFailureText(POSIXError(.ECONNRESET)) == "The connection failed: Connection reset by peer.")
    }

    @Test("any other failure is named by its type and code, never by what it says")
    func otherFailures() {
        struct Chatty: MessageError {
            let message = "LEAK"
        }
        #expect(transportFailureText(Chatty()) == "The request failed (Chatty, code 1).")
        let foreign = NSError(domain: "LEAK", code: 7, userInfo: [NSLocalizedDescriptionKey: "LEAK"])
        #expect(transportFailureText(foreign) == "The request failed (NSError, code 7).")
        #expect(transportFailureText(CancellationError()) == "The request was cancelled.")
    }
}
