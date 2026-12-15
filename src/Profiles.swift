import Foundation

enum VPNProfile: String {
    case kvpn, kvpns
    var host: String { rawValue + ".kaist.ac.kr" }
    var label: String { self == .kvpn ? "대전 VPN" : "서울 VPN" }
    var url: String { "https://" + host }
}
