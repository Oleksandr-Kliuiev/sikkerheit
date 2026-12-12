import AppKit
import Darwin

final class App: NSObject, NSApplicationDelegate {
    let card = Card()
    var item: NSStatusItem!, timer: Timer?, showObserver: NSObjectProtocol?
    let locale = Locale.preferredLanguages.first?.hasPrefix("nn") == true ? "nn" : "nb"
    var reading = false
    var verificationDirectory: URL?
    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: 28)
        if let path = Bundle.main.path(forResource: "menu-template", ofType: "png"), let image = NSImage(contentsOfFile: path) {
            image.size = NSSize(width: 22, height: 22); image.isTemplate = true; item.button?.image = image
        }
        item.button?.toolTip = "Sikkerheit"; item.button?.target = self; item.button?.action = #selector(clicked(_:))
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        showObserver = DistributedNotificationCenter.default().addObserver(forName: Notification.Name("no.vardahei.sikkerheit.show"), object: String(getuid()), queue: .main) { [weak self] _ in self?.show() }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in self?.refresh() }
        if !CommandLine.arguments.contains("--background") { show() }
        if let output = verificationDirectory {
            Timer.scheduledTimer(withTimeInterval: 3, repeats: false) { _ in
                self.card.panel.orderOut(nil); try? Data("hidden".utf8).write(to: output.appendingPathComponent("hidden.txt"))
            }
            Timer.scheduledTimer(withTimeInterval: 7, repeats: false) { _ in
                let visible = self.card.panel.isVisible
                let originalHeight = self.card.panel.frame.height
                self.scope()
                var insideScreen = self.card.panel.screen?.visibleFrame.contains(self.card.panel.frame) == true
                self.help(); self.card.preview = true; self.show()
                insideScreen = insideScreen && self.card.panel.screen?.visibleFrame.contains(self.card.panel.frame) == true
                self.card.page = "status"; self.card.preview = false; self.show()
                let compactAgain = self.card.panel.frame.height == originalHeight
                if let bitmap = self.card.document.bitmapImageRepForCachingDisplay(in: self.card.document.bounds) {
                    self.card.document.cacheDisplay(in: self.card.document.bounds, to: bitmap)
                    try? bitmap.representation(using: .png, properties: [:])?.write(to: output.appendingPathComponent("live.png"))
                }
                let result: [String: Any] = ["pid": getpid(), "uid": getuid(), "visibleAfterSecondLaunch": visible, "menuIcon": self.item.button?.image != nil,
                                           "templateIcon": self.item.button?.image?.isTemplate == true, "width": self.card.panel.frame.width, "height": self.card.panel.frame.height, "compactAgain": compactAgain, "navigationInsideScreen": insideScreen]
                try? JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted]).write(to: output.appendingPathComponent("live.json"))
            }
            Timer.scheduledTimer(withTimeInterval: 10, repeats: false) { _ in NSApp.terminate(nil) }
        }
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool { show(); return false }
    @objc func clicked(_ sender: Any?) {
        if NSApp.currentEvent?.type == .rightMouseUp {
            let menu = NSMenu()
            for (title, action) in [(card.model["status"], #selector(show)), (card.model["scope"], #selector(scope)), (card.model["help"], #selector(help))] {
                let entry = NSMenuItem(title: title, action: action, keyEquivalent: ""); entry.target = self; menu.addItem(entry)
            }
            menu.addItem(.separator()); let exit = NSMenuItem(title: card.model["exit"], action: #selector(quit), keyEquivalent: "q"); exit.target = self; menu.addItem(exit)
            item.menu = menu; item.button?.performClick(nil); item.menu = nil
        } else if card.panel.isVisible { card.panel.orderOut(nil) } else { card.page = "status"; show() }
    }
    @objc func scope() { card.page = "scope"; card.preview = false; show() }
    @objc func help() { card.page = "help"; card.preview = false; show() }
    @objc func quit() { NSApp.terminate(nil) }
    @objc func show() {
        if !card.panel.isVisible { card.copyReceipt = ""; card.preview = false }
        card.dark = NSApp.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        card.render()
        let screen = item.button?.window?.screen ?? NSScreen.main!
        let anchor = item.button?.window?.frame ?? screen.visibleFrame
        let size = card.panel.frame.size
        card.panel.setFrameOrigin(NSPoint(x: max(screen.visibleFrame.minX+12, min(anchor.maxX-size.width, screen.visibleFrame.maxX-size.width-12)), y: max(screen.visibleFrame.minY+12, anchor.minY-size.height-8)))
        NSApp.activate(ignoringOtherApps: true); card.panel.makeKeyAndOrderFront(nil)
    }
    func refresh() {
        if reading { return }; reading = true
        DispatchQueue.global(qos: .utility).async {
            let result = Self.read(locale: self.locale)
            DispatchQueue.main.async {
                self.reading = false
                if let result { self.card.model = result }
                else {
                    var unknown = self.card.model.fields
                    unknown["title"] = self.locale == "nn" ? "Status er ikkje stadfesta" : "Status er ikke bekreftet"
                    unknown["description"] = self.locale == "nn" ? "Opplysningane er utilgjengelege eller utdaterte." : "Opplysningene er utilgjengelige eller utdaterte."
                    unknown["tone"] = "neutral"
                    for key in ["contact", "collection", "updated"] { unknown[key] = self.locale == "nn" ? "Ingen stadfesta opplysningar" : "Ingen bekreftede opplysninger" }
                    unknown["diagnostic"] = "Sikkerheit\n" + (unknown["title"] as! String); self.card.model = CardModel(fields: unknown)
                }
                self.item.button?.toolTip = "Sikkerheit: " + self.card.model["title"]
                if self.card.panel.isVisible { self.card.dark = NSApp.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua; self.card.render() }
            }
        }
    }
    static func read(locale: String, sample: String? = nil) -> CardModel? {
        guard let resources = Bundle.main.resourceURL else { return nil }
        let process = Process(); process.executableURL = resources.appendingPathComponent("Bridge/Sikkerheit.Agent.Desktop")
        process.arguments = ["--locale", locale] + (sample == nil ? ["--status"] : ["--verify-model", sample!])
        let pipe = Pipe(); process.standardOutput = pipe; process.standardError = FileHandle.nullDevice
        do {
            try process.run(); let data = pipe.fileHandleForReading.readDataToEndOfFile(); process.waitUntilExit()
            guard process.terminationStatus == 0, data.count <= 16384, let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
            return CardModel(fields: fields)
        } catch { return nil }
    }
}

if geteuid() == 0 { exit(5) }
let application = NSApplication.shared
application.setActivationPolicy(.accessory)
if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--verify-ui" {
    exit(verifyMacUI(output: CommandLine.arguments[2]))
}
let live = CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--verify-live" ? URL(fileURLWithPath: CommandLine.arguments[2]) : nil
if live == nil && CommandLine.arguments.count > 1 && CommandLine.arguments != [CommandLine.arguments[0], "--background"] { exit(87) }
if let id = Bundle.main.bundleIdentifier, let other = NSRunningApplication.runningApplications(withBundleIdentifier: id).first(where: { $0.processIdentifier != getpid() }) {
    if !CommandLine.arguments.contains("--background") {
        DistributedNotificationCenter.default().postNotificationName(Notification.Name("no.vardahei.sikkerheit.show"), object: String(getuid()), userInfo: nil, deliverImmediately: true)
    }; _ = other; exit(0)
}
if let live {
    if FileManager.default.fileExists(atPath: live.path) { exit(80) }
    do { try FileManager.default.createDirectory(at: live, withIntermediateDirectories: false) } catch { exit(1) }
}
let delegate = App(); delegate.verificationDirectory = live; application.delegate = delegate; application.run()
