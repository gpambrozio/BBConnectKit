import Foundation

/// A URL's host as the WHATWG URL standard serializes it, which is what bb's
/// server compares a proof's `htu` with (JavaScript's `new URL`): IPv6
/// literals compressed and lowercased (`[0:0:0:0:0:0:0:1]` is `[::1]`, an
/// embedded IPv4 tail is hex: `[::ffff:192.168.1.2]` is `[::ffff:c0a8:102]`),
/// IPv4 in its shorter or numeric forms as four decimals (`127.1` is
/// `127.0.0.1`), and any other host lowercased. Only the proof uses it; a
/// sign-in's origin (its storage identity) stays as the user's URL had it.
enum WHATWGHost {
    /// Nil for a host the standard refuses (an IPv6 zone id, an IPv4 part out
    /// of range): bb could not have parsed the request's URL either.
    static func serialized(_ host: String) -> String? {
        if host.hasPrefix("["), host.hasSuffix("]") {
            return ipv6(String(host.dropFirst().dropLast())).map { "[\($0)]" }
        }
        let host = host.lowercased()
        guard endsInANumber(host) else { return host }
        return ipv4(host)
    }

    // MARK: - IPv6

    /// RFC 4291 text (parsed by `inet_pton`), serialized as the standard's
    /// IPv6 serializer: pieces in lowercase hex without leading zeros, and the
    /// first longest run of two or more zero pieces as `::`. No IPv4 form.
    static func ipv6(_ text: String) -> String? {
        // WHATWG has no zone id (`%en0`); the system's parser may take one.
        guard !text.contains("%") else { return nil }
        var address = in6_addr()
        guard inet_pton(AF_INET6, text, &address) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: &address) { Array($0) }
        let pieces = (0..<8).map { UInt16(bytes[2 * $0]) << 8 | UInt16(bytes[2 * $0 + 1]) }

        var compress: Range<Int>?
        var index = 0
        while index < 8 {
            guard pieces[index] == 0 else { index += 1; continue }
            var end = index
            while end < 8, pieces[end] == 0 { end += 1 }
            if end - index > 1, end - index > (compress?.count ?? 0) { compress = index..<end }
            index = end
        }

        var text = ""
        index = 0
        while index < 8 {
            if let compress, index == compress.lowerBound {
                text += index == 0 ? "::" : ":"
                index = compress.upperBound
                continue
            }
            text += String(pieces[index], radix: 16)
            if index < 7 { text += ":" }
            index += 1
        }
        return text
    }

    // MARK: - IPv4

    /// The standard's "ends in a number": the last label (past one trailing
    /// dot) is all digits, or a number the IPv4 parser reads (`0x7f`).
    static func endsInANumber(_ host: String) -> Bool {
        var parts = host.split(separator: ".", omittingEmptySubsequences: false)
        if parts.last == "" {
            guard parts.count > 1 else { return false }
            parts.removeLast()
        }
        guard let last = parts.last, !last.isEmpty else { return false }
        if last.allSatisfy({ $0.isASCII && $0.isNumber }) { return true }
        return ipv4Number(last) != nil
    }

    /// The standard's IPv4 parser: one to four parts, each decimal, octal
    /// (a leading 0) or hex (0x); the last part fills the bytes left.
    static func ipv4(_ host: String) -> String? {
        var parts = host.split(separator: ".", omittingEmptySubsequences: false)
        if parts.last == "", parts.count > 1 { parts.removeLast() }
        guard (1...4).contains(parts.count) else { return nil }
        var numbers: [UInt64] = []
        for part in parts {
            guard let number = ipv4Number(part) else { return nil }
            numbers.append(number)
        }
        guard numbers.dropLast().allSatisfy({ $0 <= 255 }) else { return nil }
        let last = numbers.removeLast()
        guard last < UInt64(1) << (8 * (5 - parts.count)) else { return nil }
        var address = last
        for (index, number) in numbers.enumerated() {
            address += number << (8 * (3 - index))
        }
        return (0..<4).map { String((address >> (8 * (3 - $0))) & 0xFF) }.joined(separator: ".")
    }

    static func ipv4Number(_ part: Substring) -> UInt64? {
        guard !part.isEmpty else { return nil }
        var digits = part
        var radix = 10
        if digits.lowercased().hasPrefix("0x") {
            radix = 16
            digits = digits.dropFirst(2)
        } else if digits.count > 1, digits.hasPrefix("0") {
            radix = 8
            digits = digits.dropFirst()
        }
        guard digits.allSatisfy({ $0.isASCII && ($0.hexDigitValue ?? radix) < radix }) else { return nil }
        let significant = digits.drop { $0 == "0" }
        if significant.isEmpty { return 0 }
        // Twelve digits are past 32 bits in every radix, which the parser
        // refuses anyway; this keeps the number inside UInt64.
        guard significant.count < 12 else { return nil }
        return UInt64(significant, radix: radix)
    }
}
