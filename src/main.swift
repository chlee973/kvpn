import AppKit
import Foundation
import Darwin
import LocalAuthentication

signal(SIGPIPE, SIG_IGN)

func socketAddress(_ path: String) -> sockaddr_un {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let bytes = Array(path.utf8CString)
    precondition(bytes.count <= MemoryLayout.size(ofValue: address.sun_path))
    withUnsafeMutableBytes(of: &address.sun_path) { dst in
        bytes.withUnsafeBytes { src in dst.copyBytes(from: src) }
    }
    return address
}

func addressCall(_ fd: Int32, _ path: String, bindSocket: Bool) -> Int32 {
    var addr = socketAddress(path)
    return withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bindSocket ? Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                       : Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
}

func readLineFD(_ fd: Int32, limit: Int = 16384) -> String? {
    var bytes = [UInt8]()
    while bytes.count < limit {
        var byte: UInt8 = 0
        let n = Darwin.read(fd, &byte, 1)
        if n < 0 && errno == EINTR { continue }
        guard n == 1 else { return nil }
        if byte == 10 { return String(bytes: bytes, encoding: .utf8) }
        bytes.append(byte)
    }
    return nil
}

@discardableResult func writeFD(_ fd: Int32, _ text: String) -> Bool {
    let data = Array(text.utf8)
    return data.withUnsafeBytes { bytes in
        var sent = 0
        while sent < bytes.count {
            let n = Darwin.write(fd, bytes.baseAddress!.advanced(by: sent), bytes.count - sent)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            sent += n
        }
        return true
    }
}

func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
func appleQuote(_ s: String) -> String {
    "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

func cookieValid(_ value: String) -> Bool {
    guard value.hasPrefix("DSID="), value.count > 5, value.utf8.count <= 4096 else { return false }
    return value.dropFirst(5).utf8.allSatisfy {
        (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [43, 47, 61, 45, 95].contains($0)
    }
}

func socketPathValid(_ path: String) -> Bool {
    path.range(of: #"^/tmp/kaist-vpn\.[A-Za-z0-9]{6}/session\.sock$"#, options: .regularExpression) != nil
}

func findOpenConnect() -> String? {
    let fm = FileManager.default
    var candidates = [
        "/opt/homebrew/bin/openconnect",
        "/usr/local/bin/openconnect"
    ]
    if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
        for dir in pathEnv.split(separator: ":") where !dir.isEmpty {
            let candidate = String(dir) + "/openconnect"
            if !candidates.contains(candidate) { candidates.append(candidate) }
        }
    }
    for path in candidates {
        if fm.isExecutableFile(atPath: path) { return path }
    }
    return nil
}

func findPython() -> String {
    let fm = FileManager.default
    for path in ["/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"] {
        if fm.isExecutableFile(atPath: path) { return path }
    }
    return "/usr/bin/python3"
}

enum TerminalApp: String, CaseIterable {
    case ghostty
    case iterm2
    case wezterm
    case kitty
    case alacritty
    case terminal

    var displayName: String {
        switch self {
        case .ghostty: return "Ghostty"
        case .iterm2: return "iTerm2"
        case .wezterm: return "WezTerm"
        case .kitty: return "Kitty"
        case .alacritty: return "Alacritty"
        case .terminal: return "Terminal"
        }
    }

    var appBundleNames: [String] {
        switch self {
        case .ghostty: return ["Ghostty.app"]
        case .iterm2: return ["iTerm.app"]
        case .wezterm: return ["WezTerm.app"]
        case .kitty: return ["kitty.app"]
        case .alacritty: return ["Alacritty.app"]
        case .terminal: return []
        }
    }

    var installedPath: String? {
        if self == .terminal { return "/System/Applications/Utilities/Terminal.app" }
        let fm = FileManager.default
        let roots = ["/Applications", NSHomeDirectory() + "/Applications"]
        for root in roots {
            for bundle in appBundleNames {
                let path = root + "/" + bundle
                var isDir: ObjCBool = false
                if fm.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue {
                    return path
                }
            }
        }
        return nil
    }

    var isInstalled: Bool { installedPath != nil }

    static func autoDetect() -> TerminalApp {
        for app in TerminalApp.allCases where app != .terminal {
            if app.isInstalled { return app }
        }
        return .terminal
    }
}

let terminalPrefKey = "preferredTerminal"

func savedTerminalPreference() -> String {
    UserDefaults.standard.string(forKey: terminalPrefKey) ?? "auto"
}

func resolveTerminalApp() -> TerminalApp {
    if let env = ProcessInfo.processInfo.environment["KVPN_TERMINAL"]?.lowercased(),
       let forced = TerminalApp(rawValue: env), forced.isInstalled {
        return forced
    }
    let pref = savedTerminalPreference()
    if pref != "auto", let chosen = TerminalApp(rawValue: pref), chosen.isInstalled {
        return chosen
    }
    return TerminalApp.autoDetect()
}

func sudoPamHasTouchID() -> Bool {
    for path in ["/etc/pam.d/sudo_local", "/etc/pam.d/sudo"] {
        guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
        for rawLine in content.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.contains("pam_tid.so") { return true }
        }
    }
    return false
}

func canUseSudoTouchID() -> Bool {
    guard sudoPamHasTouchID() else { return false }
    let context = LAContext()
    var error: NSError?
    return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
}

// MARK: - Built-in Privileged Tunnel Helper

func failHelper(_ message: String) -> Never {
    fputs(message + "\n", stderr)
    exit(1)
}

func safeRootDir(_ path: String) -> Bool {
    var s = stat()
    guard lstat(path, &s) == 0, s.st_uid == 0, s.st_mode & 0o022 == 0 else { return false }
    return (s.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR)
}

func runTunnelHelper(socketPath: String, profile: VPNProfile, openconnectPath: String) -> Never {
    guard geteuid() == 0, socketPathValid(socketPath), openconnectPath.hasPrefix("/"),
          FileManager.default.isExecutableFile(atPath: openconnectPath) else {
        failHelper("KVPN: invalid tunnel helper request.")
    }

    let parent = (socketPath as NSString).deletingLastPathComponent
    var parentStat = stat()
    var sockStat = stat()
    guard lstat(parent, &parentStat) == 0,
          (parentStat.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR),
          (parentStat.st_mode & 0o077) == 0,
          parentStat.st_uid != 0,
          lstat(socketPath, &sockStat) == 0,
          (sockStat.st_mode & mode_t(S_IFMT)) == mode_t(S_IFSOCK),
          (sockStat.st_mode & 0o077) == 0,
          sockStat.st_uid == parentStat.st_uid else {
        failHelper("KVPN: invalid socket ownership or permissions.")
    }
    let expectedOwner = parentStat.st_uid

    let stateDir = "/var/run/kaist-kvpn"
    if mkdir(stateDir, 0o700) != 0 && errno != EEXIST {
        failHelper("KVPN: cannot create runtime directory.")
    }
    guard safeRootDir(stateDir) else {
        failHelper("KVPN: unsafe runtime directory.")
    }
    let lockFD = open(stateDir + "/tunnel.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard lockFD >= 0, flock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
        failHelper("KVPN: another managed tunnel is running.")
    }

    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { failHelper("KVPN: socket failed.") }
    _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    guard addressCall(fd, socketPath, bindSocket: false) == 0 else {
        failHelper("KVPN: client unavailable.")
    }
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(fd, &uid, &gid) == 0, uid == expectedOwner else {
        failHelper("KVPN: incorrect client identity.")
    }

    var timeout = timeval(tv_sec: 30, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    guard let cookie = readLineFD(fd, limit: 4097), cookieValid(cookie) else {
        failHelper("KVPN: invalid or missing session.")
    }
    timeout.tv_sec = 0
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: openconnectPath)
    var ocArgs = ["--protocol=nc", "--cookie-on-stdin", "--non-inter"]
    if let caPath = Bundle.main.resourceURL?.appendingPathComponent("ca-bundle.pem").path,
       FileManager.default.isReadableFile(atPath: caPath) {
        ocArgs.append("--cafile=" + caPath)
    }
    ocArgs.append(profile.url)
    proc.arguments = ocArgs
    proc.currentDirectoryURL = URL(fileURLWithPath: "/var/empty")
    proc.environment = [
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": "/var/empty",
        "LANG": "en_US.UTF-8"
    ]

    let input = Pipe()
    let output = Pipe()
    proc.standardInput = input
    proc.standardOutput = output
    proc.standardError = output
    let writer = NSLock()
    do {
        try proc.run()
    } catch {
        failHelper("KVPN: cannot launch openconnect.")
    }
    input.fileHandleForWriting.write(Data((cookie + "\n").utf8))
    try? input.fileHandleForWriting.close()

    let stopLock = NSLock()
    var stopInitiated = false
    let stopChild: () -> Void = {
        stopLock.lock()
        let shouldStop = !stopInitiated
        stopInitiated = true
        stopLock.unlock()
        guard shouldStop, proc.isRunning else { return }
        let pid = proc.processIdentifier
        kill(pid, SIGINT)
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
            if proc.isRunning { kill(pid, SIGTERM) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) {
            if proc.isRunning { kill(pid, SIGKILL) }
        }
    }

    var signalSources = [DispatchSourceSignal]()
    for sig in [SIGTERM, SIGINT, SIGHUP] {
        signal(sig, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: sig, queue: DispatchQueue.global())
        src.setEventHandler(handler: stopChild)
        src.resume()
        signalSources.append(src)
    }

    let outputDone = DispatchGroup()
    outputDone.enter()
    DispatchQueue.global().async {
        defer { outputDone.leave() }
        let secret = String(cookie.dropFirst(5))
        while let line = readLineFD(output.fileHandleForReading.fileDescriptor, limit: 65536) {
            let clean = line.replacingOccurrences(of: secret, with: "[redacted]")
            writer.lock()
            let sent = writeFD(fd, clean + "\n")
            writer.unlock()
            if !sent {
                stopChild()
                return
            }
        }
    }
    DispatchQueue.global().async {
        _ = readLineFD(fd, limit: 32) // STOP, invalid control message, or EOF (including GUI crash/kill -9) stops child cleanly.
        stopChild()
    }

    proc.waitUntilExit()
    signalSources.forEach { $0.cancel() }
    try? output.fileHandleForWriting.close()
    _ = outputDone.wait(timeout: .now() + 3)
    writer.lock()
    writeFD(fd, "KVPN_EXIT:\(proc.terminationStatus)\n")
    writer.unlock()
    shutdown(fd, SHUT_RDWR)
    close(fd)
    close(lockFD)
    exit(proc.terminationStatus)
}

// MARK: - Menu Bar Application

final class KVPN: NSObject, NSApplicationDelegate, NSMenuDelegate {
    var ready = false
    var pendingURLs = [URL]()
    var item: NSStatusItem!
    var menu = NSMenu()
    var terminalMenuItem: NSMenuItem!
    var terminalSeparator: NSMenuItem!
    var terminalSubmenu = NSMenu()
    var statusItem: NSMenuItem!
    var connectItem: NSMenuItem!
    var stopItem: NSMenuItem!
    var stopExternalItem: NSMenuItem!
    var seoulItem: NSMenuItem!
    var stoppingExternal = false
    var profile: VPNProfile = .kvpn
    var openconnectPath: String?
    var state = "연결 안 됨"
    var active = false
    var stopping = false
    var quitting = false
    var external = false
    var generation = UUID()
    var loginProcess: Process?
    var authProcess: Process?
    var listener: Int32 = -1
    var channel: Int32 = -1
    var directory: String?
    var logText = "KVPN 준비됨. 연결 버튼으로 학교 로그인을 시작하세요.\n"
    var logDirectory: String?
    var logViewer: Process?
    var logWindowApp: String?
    var logWindowID: Int?
    var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.title = "KVPN"
        if let url = Bundle.main.url(forResource: "KVPNLogo", withExtension: "png"), let logo = NSImage(contentsOf: url) {
            logo.size = NSSize(width: 22, height: 22)
            logo.isTemplate = false
            item.button?.image = logo
            item.button?.imagePosition = .imageLeading
        }
        statusItem = NSMenuItem(title: state, action: nil, keyEquivalent: "")
        menu.addItem(statusItem); menu.addItem(.separator())
        connectItem = NSMenuItem(title: "대전 VPN 연결", action: #selector(connectVPN), keyEquivalent: "")
        connectItem.target = self; menu.addItem(connectItem)
        seoulItem = NSMenuItem(title: "서울 VPN 연결", action: #selector(connectSeoul), keyEquivalent: "")
        seoulItem.target = self; menu.addItem(seoulItem)
        stopItem = NSMenuItem(title: "연결 해제", action: #selector(disconnectVPN), keyEquivalent: "")
        stopItem.target = self; menu.addItem(stopItem)
        stopExternalItem = NSMenuItem(title: "외부 OpenConnect 종료", action: #selector(stopExternalOpenConnect), keyEquivalent: "")
        stopExternalItem.target = self; stopExternalItem.isHidden = true; menu.addItem(stopExternalItem)
        let logs = NSMenuItem(title: "상태 및 로그 보기", action: #selector(showLogs), keyEquivalent: "")
        logs.target = self; menu.addItem(logs); menu.addItem(.separator())
        let forget = NSMenuItem(title: "저장된 대전 계정 삭제…", action: #selector(forgetDaejeon), keyEquivalent: "")
        forget.target = self; menu.addItem(forget)
        let forgetSeoul = NSMenuItem(title: "저장된 서울 계정 삭제…", action: #selector(forgetSeoulAccount), keyEquivalent: "")
        forgetSeoul.target = self; menu.addItem(forgetSeoul); menu.addItem(.separator())
        terminalMenuItem = NSMenuItem(title: "터미널 앱", action: nil, keyEquivalent: "")
        terminalSubmenu.autoenablesItems = false
        terminalSubmenu.delegate = self
        terminalMenuItem.submenu = terminalSubmenu
        menu.addItem(terminalMenuItem)
        terminalSeparator = .separator()
        menu.addItem(terminalSeparator)
        let quit = NSMenuItem(title: "KVPN 종료", action: #selector(quitApp), keyEquivalent: "q")
        quit.target = self; menu.addItem(quit)
        menu.autoenablesItems = false
        menu.delegate = self
        rebuildTerminalMenu()
        item.menu = menu
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.checkExternal() }
        checkExternal(); refresh()
        ready = true
        let queued = pendingURLs; pendingURLs.removeAll()
        if !queued.isEmpty { application(NSApp, open: queued) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showLogs(); return true
    }

    func application(_ app: NSApplication, open urls: [URL]) {
        guard ready else { pendingURLs.append(contentsOf: urls); return }
        for url in urls where url.scheme == "kaist-vpn" {
            switch url.host {
            case "connect": connectVPN()
            case "connect-seoul": connectSeoul()
            case "disconnect": disconnectVPN()
            default: showLogs()
            }
        }
    }

    func append(_ text: String) {
        logText += text
        if logText.count > 60000 { logText = String(logText.suffix(50000)) }
        publishLogs()
    }

    func refresh() {
        statusItem.title = active ? profile.label + " — " + state : state
        connectItem.isEnabled = !active && !external && !stoppingExternal
        seoulItem.isEnabled = !active && !external && !stoppingExternal
        stopItem.isEnabled = active && !stopping
        stopExternalItem.isHidden = active || !external
        stopExternalItem.isEnabled = !active && external && !stoppingExternal
        item.button?.title = state == "연결됨" ? "KVPN ●" : (active ? "KVPN …" : "KVPN")
        item.button?.toolTip = statusItem.title
        publishLogs()
    }

    func checkExternal() {
        guard !active, !stoppingExternal else { return }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        p.arguments = ["-x", "openconnect"]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        do { try p.run(); p.waitUntilExit(); external = p.terminationStatus == 0 } catch { external = false }
        if external { state = "외부 OpenConnect 실행 중" }
        else if state == "외부 OpenConnect 실행 중" { state = "연결 안 됨" }
        refresh()
    }

    @objc func connectVPN() { beginConnection() }
    @objc func connectSeoul() { beginConnection(selected: .kvpns) }
    @objc func forgetDaejeon() { forgetAccount(seoul: false) }
    @objc func forgetSeoulAccount() { forgetAccount(seoul: true) }

    func menuWillOpen(_ menu: NSMenu) {
        if menu == self.menu || menu == terminalSubmenu { rebuildTerminalMenu() }
    }

    func rebuildTerminalMenu() {
        let installed = TerminalApp.allCases.filter { $0.isInstalled }
        terminalMenuItem.isHidden = installed.count <= 1
        terminalSeparator.isHidden = installed.count <= 1
        terminalSubmenu.removeAllItems()
        guard installed.count > 1 else { return }
        let pref = savedTerminalPreference()
        let detected = TerminalApp.autoDetect()
        let autoItem = NSMenuItem(title: "자동 (\(detected.displayName))", action: #selector(selectTerminal(_:)), keyEquivalent: "")
        autoItem.target = self
        autoItem.representedObject = "auto"
        autoItem.state = (pref == "auto" || TerminalApp(rawValue: pref)?.isInstalled != true) ? .on : .off
        terminalSubmenu.addItem(autoItem)
        terminalSubmenu.addItem(.separator())
        for term in installed {
            let mi = NSMenuItem(title: term.displayName, action: #selector(selectTerminal(_:)), keyEquivalent: "")
            mi.target = self
            mi.representedObject = term.rawValue
            mi.state = (pref == term.rawValue) ? .on : .off
            terminalSubmenu.addItem(mi)
        }
    }

    @objc func selectTerminal(_ sender: NSMenuItem) {
        guard let value = sender.representedObject as? String else { return }
        UserDefaults.standard.set(value, forKey: terminalPrefKey)
        rebuildTerminalMenu()
    }

    func forgetAccount(seoul: Bool) {
        guard !active else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: findPython())
        p.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("terminal-auth/terminal_login.py").path, "--forget"]
        if seoul { p.arguments?.append("--seoul") }
        var env = ProcessInfo.processInfo.environment
        env["KVPN_TERMINAL"] = resolveTerminalApp().rawValue
        p.environment = env
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { append("계정 삭제 창을 열지 못했습니다.\n") }
    }

    func beginConnection(selected: VPNProfile = .kvpn) {
        checkExternal()
        guard !active, !external else { showLogs(); return }
        guard let oc = findOpenConnect() else {
            append("OpenConnect가 설치되어 있지 않습니다. 터미널에서 'brew install openconnect'를 실행해 주세요.\n")
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "OpenConnect가 설치되어 있지 않습니다."
            alert.informativeText = "KVPN을 사용하려면 Homebrew로 OpenConnect를 설치해야 합니다.\n\n터미널에서 아래 명령어를 실행한 뒤 다시 연결해 주세요:\nbrew install openconnect"
            alert.alertStyle = .warning
            alert.runModal()
            return
        }
        openconnectPath = oc
        profile = selected
        active = true; stopping = false; generation = UUID()
        let run = generation
        let chosenTerminal = resolveTerminalApp()
        state = "학교 로그인 중"
        append("\n\(profile.label) (\(profile.host)) 학교 로그인 시작. 인증은 \(chosenTerminal.displayName) 창에서 진행합니다.\n")
        refresh()

        let p = Process(); let out = Pipe(); let err = Pipe()
        p.executableURL = URL(fileURLWithPath: findPython())
        p.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("terminal-auth/terminal_login.py").path]
        if profile == .kvpns { p.arguments?.append("--seoul") }
        var env = ProcessInfo.processInfo.environment
        env["KVPN_TERMINAL"] = chosenTerminal.rawValue
        p.environment = env
        p.standardOutput = out; p.standardError = err
        err.fileHandleForReading.readabilityHandler = { h in
            let data = h.availableData
            if data.isEmpty { h.readabilityHandler = nil; return }
        }
        loginProcess = p
        do { try p.run() } catch { ended("로그인 창을 실행하지 못했습니다."); return }
        DispatchQueue.global().async {
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            DispatchQueue.main.async {
                guard self.generation == run else { return }
                self.loginProcess = nil
                guard !self.stopping, p.terminationStatus == 0,
                      let value = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .newlines),
                      cookieValid(value)
                else { self.ended("로그인이 취소되었거나 완료되지 않았습니다."); return }
                self.startTunnel(value, run: run)
            }
        }
    }

    func startTunnel(_ cookie: String, run: UUID) {
        var template = Array("/tmp/kaist-vpn.XXXXXX".utf8CString)
        guard let ptr = mkdtemp(&template) else { ended("임시 연결 채널을 만들 수 없습니다."); return }
        let dir = String(cString: ptr); directory = dir
        let path = dir + "/session.sock"
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0, addressCall(listener, path, bindSocket: true) == 0, listen(listener, 1) == 0 else {
            ended("로컬 연결 채널을 열 수 없습니다."); return
        }
        chmod(path, 0o600)
        let server = listener
        authorizeTunnel(path: path, run: run, touchID: canUseSudoTouchID())
        DispatchQueue.global().async {
            let fd = accept(server, nil, nil)
            guard fd >= 0 else { return }
            var uid: uid_t = 999; var gid: gid_t = 999
            guard getpeereid(fd, &uid, &gid) == 0, uid == 0 else { close(fd); return }
            var allowed = false
            DispatchQueue.main.sync {
                if self.generation == run && !self.stopping && self.active {
                    self.channel = fd; allowed = true; self.state = "VPN 연결 중"; self.refresh()
                }
            }
            guard allowed else { shutdown(fd, SHUT_RDWR); close(fd); return }
            writeFD(fd, cookie + "\n")
            while let line = readLineFD(fd) {
                DispatchQueue.main.async {
                    guard self.generation == run, self.active else { return }
                    if line.hasPrefix("KVPN_EXIT:") { return }
                    self.append(line + "\n")
                    if !self.stopping && (line.contains("ESP session established") || line.contains("Connected as ") || (line.hasPrefix("Configured as ") && line.contains("SSL connected"))) {
                        self.state = "연결됨"; self.refresh()
                    }
                }
            }
        }
    }

    func authorizeTunnel(path: String, run: UUID, touchID: Bool) {
        guard generation == run, active, !stopping else { return }
        guard let helperExec = Bundle.main.executableURL?.path, let oc = openconnectPath else {
            ended("실행 경로를 확인할 수 없습니다."); return
        }
        state = touchID ? "Touch ID 인증 중" : "관리자 인증 및 VPN 연결 중"; refresh()
        append(touchID ? "Touch ID로 VPN 연결을 승인해주세요.\n" : "macOS 관리자 인증창에서 VPN 연결을 허용해주세요.\n")
        // The AppleScript contains executable/socket paths only, never credentials.
        let command = [helperExec, "--tunnel-helper", path, profile.rawValue, oc].map(shellQuote).joined(separator: " ")
        let script = "with timeout of 86400 seconds\ndo shell script " + appleQuote(command) + " with administrator privileges\nend timeout"
        let auth = Process()
        if touchID {
            auth.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            auth.arguments = ["-k", "-S", "--", helperExec, "--tunnel-helper", path, profile.rawValue, oc]
        } else {
            auth.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            auth.arguments = ["-e", script]
        }
        auth.standardInput = FileHandle.nullDevice
        auth.standardOutput = FileHandle.nullDevice; auth.standardError = FileHandle.nullDevice
        authProcess = auth
        auth.terminationHandler = { p in
            DispatchQueue.main.async {
                guard self.generation == run else { return }
                self.authProcess = nil
                if self.active {
                    if touchID && p.terminationStatus != 0 && self.channel < 0 && !self.stopping {
                        self.append("Touch ID로 승인되지 않아 macOS 관리자 암호창으로 전환합니다.\n")
                        self.authorizeTunnel(path: path, run: run, touchID: false)
                        return
                    }
                    self.ended(p.terminationStatus == 0 ? "VPN 종료 완료." : "관리자 인증 취소 또는 VPN 종료. 로그를 확인하세요.")
                }
            }
        }
        do { try auth.run() } catch {
            authProcess = nil
            if touchID { authorizeTunnel(path: path, run: run, touchID: false) }
            else { ended("관리자 인증창을 실행할 수 없습니다.") }
        }
    }

    @objc func disconnectVPN() {
        guard active, !stopping else { return }
        stopping = true; state = "연결 해제 중"; refresh()
        if let p = loginProcess, p.isRunning { p.terminate(); return }
        if channel >= 0 { writeFD(channel, "STOP\n"); return }
        if let p = authProcess, p.isRunning { p.terminate() }
        ended("연결을 취소했습니다.")
    }

    @objc func stopExternalOpenConnect() {
        guard !active, external, !stoppingExternal else { return }
        stoppingExternal = true
        state = "외부 OpenConnect 종료 중"
        append("외부 OpenConnect 종료를 요청합니다.\n")
        refresh()
        runStopExternal(touchID: canUseSudoTouchID())
    }

    func runStopExternal(touchID: Bool) {
        let p = Process()
        if touchID {
            p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            p.arguments = ["-k", "-S", "--", "/usr/bin/pkill", "-INT", "-x", "openconnect"]
        } else {
            let script = "do shell script \"/usr/bin/pkill -INT -x openconnect\" with administrator privileges"
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
        }
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { proc in
            DispatchQueue.main.async {
                if touchID && proc.terminationStatus != 0 {
                    self.runStopExternal(touchID: false)
                    return
                }
                self.stoppingExternal = false
                if proc.terminationStatus == 0 {
                    self.append("외부 OpenConnect에 종료 신호를 보냈습니다.\n")
                } else {
                    self.append("외부 OpenConnect 종료가 취소되었거나 실패했습니다.\n")
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    self.checkExternal()
                }
            }
        }
        do {
            try p.run()
        } catch {
            if touchID {
                runStopExternal(touchID: false)
            } else {
                stoppingExternal = false
                append("외부 OpenConnect 종료 창을 실행하지 못했습니다.\n")
                checkExternal()
            }
        }
    }

    func ended(_ message: String) {
        append(message + "\n")
        if channel >= 0 { shutdown(channel, SHUT_RDWR); close(channel); channel = -1 }
        if listener >= 0 { shutdown(listener, SHUT_RDWR); close(listener); listener = -1 }
        if let dir = directory { try? FileManager.default.removeItem(atPath: dir); directory = nil }
        generation = UUID(); active = false; stopping = false; state = "연결 안 됨"; refresh()
        if quitting { NSApp.terminate(nil) }
    }

    func publishLogs() {
        guard let dir = logDirectory else { return }
        let file = URL(fileURLWithPath: dir).appendingPathComponent("snapshot.json")
        let snapshot: [String: Any] = ["status": active ? profile.label + " — " + state : state,
                                       "text": logText, "pid": Int(getpid())]
        if let data = try? JSONSerialization.data(withJSONObject: snapshot) {
            do {
                try data.write(to: file, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            } catch { NSLog("KVPN: cannot publish log snapshot") }
        }
    }

    @objc func showLogs() {
        if let existing = logViewer, existing.isRunning { return }
        if let appName = logWindowApp, let wid = logWindowID {
            let focusScript = """
            tell application "\(appName)"
                if exists window id \(wid) then
                    set index of window id \(wid) to 1
                    activate
                    return "focused"
                end if
            end tell
            """
            let check = Process()
            let out = Pipe()
            check.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            check.arguments = ["-e", focusScript]
            check.standardOutput = out
            check.standardError = FileHandle.nullDevice
            if (try? check.run()) != nil {
                check.waitUntilExit()
                let text = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                if text == "focused" { return }
            }
            logWindowApp = nil
            logWindowID = nil
        }
        if logDirectory == nil {
            var template = Array("/tmp/kvpn-logs.XXXXXX".utf8CString)
            guard let ptr = mkdtemp(&template) else { return }
            logDirectory = String(cString: ptr)
        }
        publishLogs()
        let viewerScript = Bundle.main.resourceURL!.appendingPathComponent("terminal-auth/log_viewer.py").path
        let snapshotPath = logDirectory! + "/snapshot.json"
        let pythonExec = findPython()
        let chosen = resolveTerminalApp()
        let title = "KVPN · 상태 및 로그"

        switch chosen {
        case .ghostty:
            guard let appPath = chosen.installedPath else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            p.arguments = ["-W", "-n", "-a", appPath, "--args",
                           "--title=\(title)", "--window-width=110", "--window-height=34",
                           "--font-size=16", "--window-padding-x=24", "--window-padding-y=20",
                           "--window-save-state=never", "--quit-after-last-window-closed=true",
                           "--wait-after-command=false", "--abnormal-command-exit-runtime=0",
                           "-e", pythonExec, "-I", "-B", viewerScript, snapshotPath]
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            logViewer = p
            do { try p.run() } catch { showTerminalError(chosen.displayName) }
        case .wezterm:
            guard let appPath = chosen.installedPath else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: appPath + "/Contents/MacOS/wezterm")
            p.arguments = ["start", "--always-new-process", "--", pythonExec, "-I", "-B", viewerScript, snapshotPath]
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            logViewer = p
            do { try p.run() } catch { showTerminalError(chosen.displayName) }
        case .kitty:
            guard let appPath = chosen.installedPath else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: appPath + "/Contents/MacOS/kitty")
            p.arguments = ["--title", title, "--", pythonExec, "-I", "-B", viewerScript, snapshotPath]
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            logViewer = p
            do { try p.run() } catch { showTerminalError(chosen.displayName) }
        case .alacritty:
            guard let appPath = chosen.installedPath else { return }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: appPath + "/Contents/MacOS/alacritty")
            p.arguments = ["--title", title, "-e", pythonExec, "-I", "-B", viewerScript, snapshotPath]
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            logViewer = p
            do { try p.run() } catch { showTerminalError(chosen.displayName) }
        case .iterm2:
            let cmd = [pythonExec, "-I", "-B", viewerScript, snapshotPath].map(shellQuote).joined(separator: " ")
            let script = """
            tell application "iTerm"
                set logWin to (create window with default profile command \(appleQuote(cmd)))
                set wid to id of logWin
                activate
                return wid
            end tell
            """
            runAppleScriptLogWindow(appName: "iTerm", displayName: chosen.displayName, script: script)
        case .terminal:
            let cmd = " exec " + [pythonExec, "-I", "-B", viewerScript, snapshotPath].map(shellQuote).joined(separator: " ")
            let script = """
            set wasRunning to application "Terminal" is running
            tell application "Terminal"
                if (not wasRunning) and (count of windows) > 0 then
                    set logTab to do script \(appleQuote(cmd)) in first tab of front window
                else
                    set logTab to do script \(appleQuote(cmd))
                end if
                set logWin to first window whose selected tab is logTab
                set wid to id of logWin
                activate
                return wid
            end tell
            """
            runAppleScriptLogWindow(appName: "Terminal", displayName: chosen.displayName, script: script)
        }
    }

    func runAppleScriptLogWindow(appName: String, displayName: String, script: String) {
        let p = Process()
        let out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", script]
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { proc in
            let text = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            DispatchQueue.main.async {
                if proc.terminationStatus == 0, let wid = Int(text) {
                    self.logWindowApp = appName
                    self.logWindowID = wid
                } else if proc.terminationStatus != 0 {
                    self.showTerminalError(displayName)
                }
            }
        }
        do { try p.run() } catch { showTerminalError(displayName) }
    }

    func showTerminalError(_ name: String) {
        let alert = NSAlert()
        alert.messageText = "\(name) 로그 창을 열지 못했습니다."
        alert.runModal()
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let dir = logDirectory { try? FileManager.default.removeItem(atPath: dir) }
    }

    @objc func quitApp() {
        quitting = true
        if active { disconnectVPN() } else { NSApp.terminate(nil) }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if active { quitting = true; disconnectVPN(); return .terminateCancel }
        return .terminateNow
    }
}

// MARK: - Entry Point

let cliArgs = Array(CommandLine.arguments.dropFirst())
if cliArgs.count == 4 && cliArgs[0] == "--tunnel-helper",
   let profile = VPNProfile(rawValue: cliArgs[2]) {
    runTunnelHelper(socketPath: cliArgs[1], profile: profile, openconnectPath: cliArgs[3])
}

guard geteuid() != 0 else { exit(2) }

if cliArgs.contains("--self-test") {
    precondition(cookieValid("DSID=abc123_-/+="))
    for bad in ["DSID=", "DSID=abc;evil", "DSID=x\n", "DSID=x\r", "DSID=$(id)", "DSID=" + String(repeating: "x", count: 4097)] {
        precondition(!cookieValid(bad))
    }
    precondition(socketPathValid("/tmp/kaist-vpn.Abc123/session.sock"))
    for bad in ["/etc/passwd", "/tmp/kaist-vpn.Abc123/../session.sock", "/tmp/kaist-vpn.x/session.sock"] {
        precondition(!socketPathValid(bad))
    }
    precondition(VPNProfile(rawValue: "evil.example") == nil)
    precondition(VPNProfile.kvpn.url == "https://kvpn.kaist.ac.kr")
    precondition(VPNProfile.kvpns.url == "https://kvpns.kaist.ac.kr")
    let pair = UnsafeMutablePointer<Int32>.allocate(capacity: 2)
    precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0)
    precondition(writeFD(pair[0], "DSID=test-only\n"))
    precondition(readLineFD(pair[1]) == "DSID=test-only")
    shutdown(pair[0], SHUT_RDWR)
    precondition(readLineFD(pair[1]) == nil)
    close(pair[0]); close(pair[1]); pair.deallocate()
    precondition(shellQuote("a'b") == "'a'\\''b'")
    print("Self-test passed (openconnect: \(findOpenConnect() ?? "not found"), terminal: \(resolveTerminalApp().displayName), sudoTouchID: \(canUseSudoTouchID())).")
    exit(0)
}

let app = NSApplication.shared
let delegate = KVPN()
signal(SIGTERM, SIG_IGN)
let guiTermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
guiTermSource.setEventHandler { delegate.quitApp() }
guiTermSource.resume()
app.setActivationPolicy(.accessory)
app.delegate = delegate
app.run()
