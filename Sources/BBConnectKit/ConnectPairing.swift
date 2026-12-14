import Foundation

/// Why pairing through bb Connect did not happen. The first four are about
/// what was pasted or scanned; the rest are getbb.app's answer, named as
/// bb 0.52.0's own client names them (`codeForStatus` in
/// `packages/connect-client/src/redeem-machine.ts`).
///
/// No message carries the redeem answer's body: on success it holds the
/// credential, and a refused success is still a success on the wire.
public enum ConnectPairingError: MessageError, Equatable, Sendable {
    /// Nothing was entered.
    case emptyInput
    /// JSON that has no usable `code`.
    case missingCode
    /// Starts like JSON but does not read as bb's machine-code payload.
    case unreadableInput
    /// A pasted payload whose `apex` is not getbb.app. The code is never sent
    /// anywhere else, so it is refused rather than redeemed at getbb.app.
    ///
    /// The value names the other apex by its scheme, host and port alone,
    /// as `https://example.com`, or is `another service` when the payload's
    /// `apex` is not an http or https URL with a plain host name. It is
    /// never the payload's own text: that is not trusted, and a malformed
    /// one can hold a code or a password.
    case foreignApex(String)
    /// The bb Connect account has no free machine slots (`machine-limit`).
    case machineLimit
    /// The code was already redeemed (`already-used`, or HTTP 409).
    case alreadyUsed
    /// The code is older than its 10 minutes (`expired`, or HTTP 410).
    case expired
    /// getbb.app failed (HTTP ≥ 500) or no answer arrived; the detail says
    /// which, by the kind of failure. When no answer arrived the outcome is
    /// not known: the request may never have left, or getbb.app may have
    /// spent the code and paired a device whose credential was lost with the
    /// answer. A retry that then gets ``alreadyUsed`` shows only that the
    /// code is spent: not who spent it, nor that a device was paired, since
    /// getbb.app spends a code before it adds the device. The person checks
    /// getbb.app/dashboard for a new device with this device's name, and
    /// removes it there if one is listed.
    case unreachable(String)
    /// getbb.app refused the code for another reason.
    case refused
    /// A 2xx body that is not `{credential, machineId, serverUrl}`, whose
    /// `serverUrl` is not one label under getbb.app, or whose credential or
    /// machine id is not a header-safe token (see `Pairing`).
    case unreadableAnswer

    public var message: String {
        switch self {
        case .emptyInput: "Enter a machine code."
        case .missingCode: "That has no machine code in it."
        case .unreadableInput: "That is neither a machine code nor bb's machine-code JSON."
        case .foreignApex(let apex): "That code is for \(apex); only pairings through \(ConnectPairing.apex) are accepted."
        case .machineLimit:
            "Your bb Connect account has no free machine slots. Revoke a device you no longer use at getbb.app/dashboard, then try again."
        case .alreadyUsed: "That code was already used. Make a new one."
        case .expired: "That code has expired — codes last 10 minutes. Make a new one."
        case .unreachable(let detail): "getbb.app could not be reached: \(detail)"
        case .refused: "getbb.app did not accept that code."
        case .unreadableAnswer:
            "getbb.app answered in a way this app cannot read. It may have paired anyway: "
                + "if a new device is listed at getbb.app/dashboard, remove it there."
        }
    }
}

/// Pairing with a remote bb through bb Connect: turning a one-time machine
/// code into this device's own ``Pairing``, as bb's mobile app does.
///
/// The person makes a machine code on the computer that runs bb (bb shows
/// one as text and as a QR code; `bb connect machine-code` prints one) and
/// pastes or scans it into your app:
///
/// ```swift
/// let code = try ConnectPairing.parseInput(pasted)
/// let pairing = try await ConnectPairing.redeem(code: code, deviceName: "Ana's iPhone")
/// try store.save(pairing)
/// ```
///
/// On the wire that is `POST https://getbb.app/api/connect/redeem-machine`
/// with `{"code": …, "deviceName": …}`, answered by
/// `{credential, machineId, serverUrl}`. A code lasts 10 minutes and is
/// spent by the first redeem that reaches getbb.app.
public enum ConnectPairing {
    /// bb Connect's only production apex, `https://getbb.app`. Fixed: a
    /// pasted payload naming another is refused, and a redeemed server must
    /// live under it, so a code and the credential it buys go nowhere else.
    public static let apex = "https://getbb.app"
    static let apexHost = "getbb.app"
    static let redeemPath = "/api/connect/redeem-machine"

    /// The code in what the user pasted or scanned: a bare code; the JSON
    /// that bb's QR code and `bb connect machine-code --json` carry
    /// (`{code, serverUrl, apex, expiresAt}`), of which only `code` and
    /// `apex` are read; or a link whose query has `code` (and maybe `apex`),
    /// which bb's mobile app also accepts from a scan.
    ///
    /// - Returns: The code, trimmed, ready for ``redeem(code:deviceName:http:)``.
    /// - Throws: ``ConnectPairingError/emptyInput``,
    ///   ``ConnectPairingError/missingCode``,
    ///   ``ConnectPairingError/unreadableInput`` or
    ///   ``ConnectPairingError/foreignApex(_:)``. Nothing is sent anywhere.
    public static func parseInput(_ text: String) throws(ConnectPairingError) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw .emptyInput }
        if trimmed.range(of: "^[A-Za-z][A-Za-z0-9+.-]*://", options: .regularExpression) != nil {
            return try parseLink(trimmed)
        }
        guard trimmed.hasPrefix("{") else { return trimmed }
        guard let payload = try? JSONDecoder().decode(MachineCodePayload.self, from: Data(trimmed.utf8)) else {
            throw .unreadableInput
        }
        if let apex = payload.apex, apex != Self.apex, apex != Self.apex + "/" {
            throw .foreignApex(apexName(apex))
        }
        let code = payload.code?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !code.isEmpty else { throw .missingCode }
        return code
    }

    private static func parseLink(_ text: String) throws(ConnectPairingError) -> String {
        guard let items = URLComponents(string: text)?.queryItems else { throw .unreadableInput }
        func value(_ names: String...) -> String? {
            names.lazy.compactMap { name in items.first { $0.name == name }?.value }.first
        }
        if let apex = value("apex", "apexUrl"), apex != Self.apex, apex != Self.apex + "/" {
            throw .foreignApex(apexName(apex))
        }
        let code = value("code")?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !code.isEmpty else { throw .missingCode }
        return code
    }

    /// What a refused apex is called in ``ConnectPairingError/foreignApex(_:)``:
    /// its scheme, host and port, or `another service`. Never the text as it
    /// was scanned, which can hold anything: user information, a path, a
    /// query with a code in it.
    static func apexName(_ apex: String) -> String {
        guard let components = URLComponents(string: apex.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = components.scheme?.lowercased(), scheme == "https" || scheme == "http",
              let host = components.host?.lowercased(), (1...253).contains(host.utf8.count),
              host.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") })
        else { return "another service" }
        return "\(scheme)://\(host)" + (components.port.map { ":\($0)" } ?? "")
    }

    /// The longest `deviceName` getbb.app accepts. Its redeem route
    /// (`apps/web/src/routes/api.connect.redeem-machine.tsx` on get-bb/bb
    /// `main`, from get-bb/bb#7195) validates the field as
    /// `z.string().trim().min(1).max(128).optional()`, and refuses the whole
    /// request, code unspent, as `invalid-request` when it does not fit. zod
    /// counts JavaScript string length: UTF-16 code units.
    static let maxDeviceNameLength = 128

    /// What `deviceName` carries for a device named `name`: the name
    /// trimmed, then cut to `maxDeviceNameLength` UTF-16 code units at a
    /// character boundary, as bb's desktop app trims and slices its hostname.
    /// Nil when nothing is left, so the field is omitted rather than refused.
    static func deviceName(from name: String?) -> String? {
        // JavaScript's `trim` also strips U+FEFF, which Foundation's set lacks.
        let blank = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))
        var kept = ""
        var units = 0
        for character in (name ?? "").trimmingCharacters(in: blank) {
            units += character.utf16.count
            guard units <= maxDeviceNameLength else { break }
            kept.append(character)
        }
        let trimmed = kept.trimmingCharacters(in: blank)
        return trimmed.isEmpty ? nil : trimmed
    }

    /// Redeems `code` at getbb.app without naming the device: 0.1.0's
    /// signature, kept so a reference to it (`ConnectPairing.redeem(code:http:)`)
    /// still compiles. Prefer ``redeem(code:deviceName:http:)`` with a name,
    /// so the getbb.app dashboard can tell the device apart.
    public static func redeem(code: String, http: any HTTPClient) async throws(ConnectPairingError) -> Pairing {
        try await redeem(code: code, deviceName: nil, http: http)
    }

    /// Redeems `code` at getbb.app and returns this device's pairing with
    /// the server the code was made on. Nothing is stored: save the pairing
    /// with a ``PairingStore``.
    ///
    /// The request carries the code, the device's name when there is one,
    /// and a content type, nothing else: no credential exists yet, and this
    /// client sends no `Origin`. The name is what getbb.app/dashboard lists
    /// the device as; without it the row has nothing to tell it apart. It is
    /// trimmed and cut to the 128 UTF-16 units getbb.app accepts.
    ///
    /// No `kind` is sent, though the route takes one (`desktop`, `mobile`,
    /// `host`): getbb.app revokes a pairing that has a kind and is not used
    /// within 14 days of pairing (`isAbandonedPairing` in
    /// `apps/web/src/server/api.ts`), and an app's pairing can sit unused for
    /// longer than that. A pairing without a kind is never revoked
    /// automatically.
    ///
    /// A non-2xx answer is classified by its status and, when the body is
    /// `{error}`, its wire error. bb's client reads the body as JSON first
    /// and calls any non-JSON body unreadable; here a non-JSON refusal is
    /// still classified by status, so a proxy's HTML 502 reads as getbb.app
    /// being unreachable rather than as a bad answer.
    ///
    /// - Parameters:
    ///   - code: The machine code, as ``parseInput(_:)`` returns it.
    ///   - name: What to call this device in the getbb.app dashboard, or
    ///     nil to send no name.
    ///   - http: The transport. Must not follow redirects (``HTTPClient``).
    /// - Throws: ``ConnectPairingError``. After
    ///   ``ConnectPairingError/unreadableAnswer``, and after
    ///   ``ConnectPairingError/unreachable(_:)`` when no answer arrived, the
    ///   code may have been spent and a device paired whose credential this
    ///   app never got. Trying the code again does not settle it; the
    ///   dashboard at getbb.app does, and a stray device is removed there.
    public static func redeem(
        code: String,
        deviceName name: String? = nil,
        http: any HTTPClient = URLSessionHTTPClient.shared
    ) async throws(ConnectPairingError) -> Pairing {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { throw .emptyInput }
        var components = URLComponents()
        components.scheme = "https"
        components.host = apexHost
        components.path = redeemPath
        guard let url = components.url else { throw .unreachable("no redeem URL") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "content-type")
        // Two strings: encoding them cannot fail. Nothing was sent if it does.
        guard let body = try? JSONEncoder().encode(RedeemRequest(code: code, deviceName: deviceName(from: name))) else {
            throw .unreachable("the request could not be encoded")
        }
        request.httpBody = body

        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await http.send(request)
        } catch {
            // Named by its kind alone: a transport error may quote the body
            // it was sending, and the body holds the code.
            throw .unreachable(transportFailureText(error))
        }
        guard (200..<300).contains(response.statusCode) else {
            let wireError = (try? JSONDecoder().decode(WireError.self, from: data))?.error ?? ""
            throw refusal(status: response.statusCode, wireError: wireError)
        }
        // The decoding error's detail is dropped on purpose: the body it
        // describes holds the credential.
        guard let answer = try? JSONDecoder().decode(RedeemAnswer.self, from: data),
              let serverUrl = answer.serverUrl,
              let handle = handle(forServerURL: serverUrl),
              let serverURL = URL(string: "https://\(handle).\(apexHost)"),
              let pairing = try? Pairing(
                  serverURL: serverURL, handle: handle, machineId: answer.machineId, credential: answer.credential
              )
        else { throw .unreadableAnswer }
        return pairing
    }

    /// bb 0.52.0's `codeForStatus`, in the same order.
    static func refusal(status: Int, wireError: String) -> ConnectPairingError {
        if wireError == "machine-limit" { return .machineLimit }
        if wireError == "already-used" || status == 409 { return .alreadyUsed }
        if wireError == "expired" || status == 410 { return .expired }
        if status >= 500 { return .unreachable("HTTP \(status)") }
        return .refused
    }

    /// The label of `https://<label>.getbb.app`, or nil for anything else:
    /// another scheme or host, a port, credentials, a path, a query, or a
    /// label that is not one DNS label. Stricter than bb's `handleForApex`,
    /// which checks scheme, port, and host only; the stored URL is rebuilt
    /// from the label, so nothing else from the answer is kept anyway.
    static func handle(forServerURL string: String) -> String? {
        guard let components = URLComponents(string: string),
              components.scheme?.lowercased() == "https",
              components.user == nil,
              components.password == nil,
              components.port == nil,
              components.query == nil,
              components.fragment == nil,
              components.percentEncodedPath.isEmpty || components.percentEncodedPath == "/",
              let host = components.host?.lowercased()
        else { return nil }
        let suffix = "." + apexHost
        guard host.hasSuffix(suffix) else { return nil }
        let label = host.dropLast(suffix.count)
        guard (1...63).contains(label.count),
              label.allSatisfy({ ($0.isASCII && ($0.isLetter || $0.isNumber)) || $0 == "-" }),
              label.first != "-",
              label.last != "-"
        else { return nil }
        return String(label)
    }

    private struct MachineCodePayload: Decodable {
        let code: String?
        let apex: String?
    }

    /// Exactly the fields sent. A nil `deviceName` is left out of the JSON
    /// (synthesized `Encodable` uses `encodeIfPresent`), never sent as null,
    /// which the route's `optional()` would refuse. There is no `kind` here
    /// on purpose; see `redeem`.
    private struct RedeemRequest: Encodable {
        let code: String
        let deviceName: String?
    }

    private struct RedeemAnswer: Decodable {
        let credential: String
        let machineId: String
        let serverUrl: String?
    }

    private struct WireError: Decodable {
        let error: String
    }
}
