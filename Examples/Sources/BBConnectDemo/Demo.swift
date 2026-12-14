import BBConnectKit
import Foundation

/// `swift run bbconnect-demo [connect|direct]`: both walkthroughs, or one.
///
/// Nothing here reaches getbb.app or a real bb. The bb Connect walkthrough
/// talks to an in-process stand-in; the device sign-in walkthrough talks to
/// one on 127.0.0.1 over a real `URLSession`. See the README beside
/// Package.swift.
@main
enum Demo {
    static func main() async {
        let which = CommandLine.arguments.dropFirst().first ?? "all"
        do {
            switch which {
            case "connect": try await connectWalkthrough()
            case "direct": try await deviceSignInWalkthrough()
            case "all":
                try await connectWalkthrough()
                try await deviceSignInWalkthrough()
            default:
                print("usage: bbconnect-demo [connect|direct]")
                exit(2)
            }
            print("\nAll steps passed.")
        } catch {
            // errorText gives the sentence BBConnectKit wrote for its own
            // errors, and a readable one for anything else.
            print("\nFAILED: \(errorText(error))")
            exit(1)
        }
    }
}

/// A step that did not go as the walkthrough says it should.
struct DemoFailure: MessageError {
    let message: String
}

func section(_ title: String) {
    print("\n== \(title) ==")
}

func step(_ text: String) {
    print("\n• \(text)")
}

func note(_ text: String) {
    print("    \(text)")
}

/// The threads in bb's answer to `GET /api/v1/threads`: a top-level JSON
/// array of objects. Anything else is a failure, not an empty list.
func threadList(_ data: Data) throws -> [[String: Any]] {
    guard let threads = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
        throw DemoFailure(message: "Expected bb's thread list, a JSON array of objects.")
    }
    return threads
}

/// The walkthroughs check themselves, so running the demo in CI is a test.
func expect(_ condition: Bool, _ what: String) throws {
    guard condition else { throw DemoFailure(message: "Expected \(what).") }
}
