import Testing
@testable import BBConnectKit

struct ErrorTextTests {
    @Test("a MessageError renders as its own message")
    func messageErrorUsesItsMessage() {
        struct E: MessageError { var message: String { "boom" } }
        #expect(errorText(E()) == "boom")
    }
}
