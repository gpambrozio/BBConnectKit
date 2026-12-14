import Foundation
import Testing
@testable import BBConnectKit

struct ErrorTextTests {
    @Test("a MessageError renders as its own message")
    func messageErrorUsesItsMessage() {
        struct E: MessageError { var message: String { "boom" } }
        #expect(errorText(E()) == "boom")
    }

    @Test("a MessageError's localizedDescription is its message, not Foundation's placeholder")
    func localizedDescriptionIsTheMessage() {
        struct E: MessageError { var message: String { "boom" } }
        let errors: [any Error] = [
            E(), ConnectPairingError.expired, ConnectSessionError.revoked(handle: "mini"), DeviceAccessError.signedOut,
            PairingValidationError.credential, DeviceAccessValidationError.label, KeychainPairingStoreError.unencodable,
        ]
        for error in errors {
            #expect(error.localizedDescription == errorText(error))
            #expect((error as NSError).localizedDescription == errorText(error))
            #expect((error as? any LocalizedError)?.errorDescription == errorText(error))
        }
        #expect(ConnectPairingError.expired.localizedDescription == "That code has expired — codes last 10 minutes. Make a new one.")
    }

    @Test("a conforming type's own errorDescription still wins")
    func ownErrorDescriptionWins() {
        struct E: MessageError {
            var message: String { "for the screen" }
            var errorDescription: String? { "for the system" }
        }
        #expect(E().localizedDescription == "for the system")
        #expect(errorText(E()) == "for the screen")
    }

    @Test("system errors keep their own words, and other errors are named by case")
    func otherErrors() {
        enum Plain: Error { case broke }
        #expect(errorText(URLError(.timedOut)) == URLError(.timedOut).localizedDescription)
        #expect(errorText(Plain.broke) == "broke")
    }
}
