import Foundation
import Testing
@testable import BBConnectKit

struct RedactionTests {
    @Test("every occurrence of a secret is replaced by the placeholder")
    func scrubsEveryOccurrence() {
        #expect(Redaction.scrub("cred-test", from: "sent cred-test, got cred-test back") == "sent <redacted>, got <redacted> back")
        #expect(Redaction.scrub("cred-test", from: "nothing here") == "nothing here")
        #expect(Redaction.placeholder == "<redacted>")
        #expect(Pairing.redacted == Redaction.placeholder)
    }

    @Test("an empty secret replaces nothing")
    func emptySecret() {
        #expect(Redaction.scrub("", from: "as it was") == "as it was")
        #expect(Redaction.scrub(["", ""], from: "as it was") == "as it was")
    }

    @Test("several secrets are replaced longest first, so one inside another leaves no tail")
    func longestFirst() {
        let text = "Cookie: name=bbs_value; header was name=bbs_value and value bbs_value"
        let scrubbed = Redaction.scrub(["bbs_value", "name=bbs_value"], from: text)
        #expect(scrubbed == "Cookie: <redacted>; header was <redacted> and value <redacted>")
        #expect(!scrubbed.contains("bbs_value"))
        #expect(!scrubbed.contains("name="))
    }

    @Test("the kit's own scrubbing is the same tool")
    func internalScrubbing() {
        #expect(scrubbing("cred-test", from: "reset while sending cred-test") == "reset while sending <redacted>")
    }
}
