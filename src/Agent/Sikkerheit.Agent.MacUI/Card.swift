import AppKit
import CoreText

final class FlippedView: NSView { override var isFlipped: Bool { true } }
final class CardPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { orderOut(nil) }
}

struct CardModel {
    var fields: [String: Any]
    subscript(_ key: String) -> String { fields[key] as? String ?? "" }
    var groups: [[String: String]] { fields["groups"] as? [[String: String]] ?? [] }
}

final class Card: NSObject {
    let panel = CardPanel(contentRect: NSRect(x: 0, y: 0, width: 412, height: 500), styleMask: [.borderless], backing: .buffered, defer: false)
    var model = CardModel(fields: ["title": "Status er ikke bekreftet", "description": "Opplysningene er utilgjengelige eller utdaterte.", "help": "Hjelp", "scope": "Hva kontrolleres?", "status": "Status"]) {
        didSet { if oldValue["diagnostic"] != model["diagnostic"] { copyReceipt = "" } }
    }
    var page = "status", preview = false
    var copyReceipt = ""
    var requestedWidth: CGFloat = 412
    var dark = false
    var document = FlippedView()
    var labels: [NSTextField] = []
    private var actions: [() -> Void] = []
    var ink: NSColor { dark ? color(0xeef3fa) : color(0x172331) }
    var muted: NSColor { dark ? color(0xb0bdcb) : color(0x526171) }
    var background: NSColor { dark ? color(0x202329) : color(0xf5f6f8) }
    var blue: NSColor { dark ? color(0xa4c5ff) : color(0x174fba) }
    var soft: NSColor { dark ? color(0x263952) : color(0xeaf1ff) }

    override init() {
        super.init()
        panel.title = "Sikkerheit"; panel.isOpaque = false; panel.backgroundColor = .clear
        panel.hasShadow = true; panel.isReleasedWhenClosed = false
        panel.level = .floating; panel.collectionBehavior = [.moveToActiveSpace]
        panel.setAccessibilityLabel("Sikkerheit")
    }
    func color(_ value: Int) -> NSColor { NSColor(srgbRed: CGFloat((value >> 16) & 255)/255, green: CGFloat((value >> 8) & 255)/255, blue: CGFloat(value & 255)/255, alpha: 1) }
    @discardableResult private func label(_ text: String, x: CGFloat, y: CGFloat, width: CGFloat, size: CGFloat = 14, strong: Bool = false, muted: Bool = false, parent: NSView? = nil) -> CGFloat {
        let field = NSTextField(wrappingLabelWithString: text)
        field.font = .systemFont(ofSize: size, weight: strong ? .semibold : .regular)
        field.textColor = muted ? self.muted : ink
        field.maximumNumberOfLines = 0; field.lineBreakMode = .byWordWrapping
        let bounds = (text as NSString).boundingRect(with: NSSize(width: max(1, width-4), height: 10000), options: [.usesLineFragmentOrigin, .usesFontLeading], attributes: [.font: field.font!])
        let height = max(ceil(bounds.height), ceil(field.font!.ascender-field.font!.descender+field.font!.leading)) + 8
        field.frame = NSRect(x: x, y: y, width: width, height: height)
        (parent ?? document).addSubview(field); labels.append(field)
        return y + height
    }
    private func button(_ title: String, x: CGFloat, y: CGFloat, width: CGFloat, soft: Bool = false, action: @escaping () -> Void) {
        let control = NSButton(title: title, target: self, action: #selector(invoke(_:)))
        control.tag = actions.count; actions.append(action)
        control.frame = NSRect(x: x, y: y, width: width, height: 40)
        control.isBordered = false; control.font = .systemFont(ofSize: 14)
        control.contentTintColor = blue; control.wantsLayer = true
        control.layer?.backgroundColor = (soft ? self.soft : .clear).cgColor; control.layer?.cornerRadius = 6
        control.focusRingType = .default; control.setAccessibilityLabel(title)
        document.addSubview(control)
    }
    @objc private func invoke(_ sender: NSButton) { actions[sender.tag]() }
    private func surface(_ frame: NSRect) -> FlippedView {
        let view = FlippedView(frame: frame); view.wantsLayer = true
        view.layer?.backgroundColor = (dark ? color(0x2a2e35) : .white).cgColor
        view.layer?.cornerRadius = 8; view.layer?.borderWidth = 1
        view.layer?.borderColor = (dark ? color(0x454c56) : color(0xdce2e9)).cgColor
        document.addSubview(view); return view
    }
    private func navigate(_ target: String) { page = target; preview = false; copyReceipt = ""; render() }

    func render() {
        labels.removeAll(); actions.removeAll(); document = FlippedView()
        let width = min(412, requestedWidth), gutter: CGFloat = width < 360 ? 16 : 24
        document.frame = NSRect(x: 0, y: 0, width: width, height: 1000)
        document.wantsLayer = true; document.layer?.backgroundColor = background.cgColor; document.layer?.cornerRadius = 12
        if let path = Bundle.main.path(forResource: dark ? "mark-dark" : "mark", ofType: "png"), let image = NSImage(contentsOfFile: path) {
            let logo = NSImageView(frame: NSRect(x: gutter, y: 12, width: 24, height: 24)); logo.image = image
            logo.imageScaling = .scaleProportionallyUpOrDown; logo.setAccessibilityLabel("Vardahei IT"); document.addSubview(logo)
        }
        label("Sikkerheit", x: gutter+32, y: 0, width: 160, strong: true)
        let wordmark = labels.last!
        let brandLine = CTLineCreateWithAttributedString(NSAttributedString(string: wordmark.stringValue, attributes: [.font: wordmark.font!]))
        let glyphs = CTLineGetBoundsWithOptions(brandLine, [.useGlyphPathBounds])
        // Align visible glyphs to the symbol's centre, not NSTextField's padded frame.
        wordmark.setFrameOrigin(NSPoint(x: gutter+32, y: 24-wordmark.firstBaselineOffsetFromTop+glyphs.midY))
        button("×", x: width-44, y: 4, width: 36) { [weak self] in self?.panel.orderOut(nil) }
        let available = width - 2*gutter
        var y: CGFloat = 64
        if page != "status" {
            button("← " + model["status"], x: gutter, y: 48, width: 150) { [weak self] in self?.navigate("status") }; y = 104
        }
        if page == "status" {
            let symbol = NSTextField(labelWithString: model["tone"] == "positive" ? "✓" : model["tone"] == "error" ? "Ⅱ" : "?")
            symbol.font = .systemFont(ofSize: 24); symbol.textColor = blue; symbol.alignment = .center
            symbol.frame = NSRect(x: gutter, y: y, width: 44, height: 44); symbol.wantsLayer = true
            let tone = model["tone"]
            symbol.textColor = tone == "positive" ? color(dark ? 0x9de3bd : 0x176340) : tone == "error" ? color(dark ? 0xffbac0 : 0xa12c36) : tone == "warning" ? color(dark ? 0xf5d398 : 0x805000) : blue
            let fill = tone == "positive" ? color(dark ? 0x233d32 : 0xe9f5ee) : tone == "error" ? color(dark ? 0x462d34 : 0xffedf0) : tone == "warning" ? color(dark ? 0x443923 : 0xfff4dc) : soft
            symbol.layer?.backgroundColor = fill.cgColor; symbol.layer?.cornerRadius = 12; document.addSubview(symbol)
            let textX = gutter+56
            y = label(model["title"], x: textX, y: y, width: width-gutter-textX, size: 20, strong: true)+4
            y = max(label(model["description"], x: textX, y: y, width: width-gutter-textX, muted: true), 108)+24
            let facts = surface(NSRect(x: gutter, y: y, width: available, height: 160))
            var row = label(model["contactLabel"], x: 16, y: 12, width: available-32, muted: true, parent: facts)
            row = label(model["contact"], x: 16, y: row+2, width: available-32, parent: facts)+12
            let line = NSBox(frame: NSRect(x: 16, y: row, width: available-32, height: 1)); line.boxType = .separator; facts.addSubview(line)
            row = label(model["collectionLabel"], x: 16, y: row+12, width: available-32, muted: true, parent: facts)
            row = label(model["collection"], x: 16, y: row+2, width: available-32, parent: facts)+12
            facts.setFrameSize(NSSize(width: available, height: row)); y += row+16
            y = label(model["note"], x: gutter, y: y, width: available, size: 12, muted: true)+16
            if available >= 330 {
                button(model["help"], x: gutter, y: y, width: 72, soft: true) { [weak self] in self?.navigate("help") }
                button(model["scope"], x: width-gutter-170, y: y, width: 170) { [weak self] in self?.navigate("scope") }; y += 56
            } else {
                button(model["help"], x: gutter, y: y, width: available, soft: true) { [weak self] in self?.navigate("help") }; y += 48
                button(model["scope"], x: gutter, y: y, width: available) { [weak self] in self?.navigate("scope") }; y += 56
            }
        } else if page == "scope" {
            y = label(model["scope"], x: gutter, y: y, width: available, size: 20, strong: true)+8
            y = label(model["scopeIntro"], x: gutter, y: y, width: available, muted: true)+16
            for group in model.groups {
                y = label(group["title"] ?? "", x: gutter, y: y, width: available, strong: true)
                y = label(group["description"] ?? "", x: gutter, y: y+2, width: available, size: 12, muted: true)+16
            }
            y = label(model["scopeNote"], x: gutter, y: y, width: available, size: 12, muted: true)+16
        } else {
            y = label(model["help"], x: gutter, y: y, width: available, size: 20, strong: true)+8
            y = label(model["helpText"], x: gutter, y: y, width: available, muted: true)+16
            button(model["showDiagnostic"], x: gutter, y: y, width: available, soft: true) { [weak self] in self?.preview = true; self?.render() }; y += 56
            if preview {
                let box = surface(NSRect(x: gutter, y: y, width: available, height: 200))
                let bottom = label(model["diagnostic"], x: 16, y: 12, width: available-32, parent: box)+12
                labels.last?.isSelectable = true; box.setFrameSize(NSSize(width: available, height: bottom)); y += bottom+16
                button(model["copy"], x: gutter, y: y, width: available, soft: true) { [weak self] in
                    guard let self else { return }; NSPasteboard.general.clearContents()
                    let ok = NSPasteboard.general.setString(self.model["diagnostic"], forType: .string)
                    self.copyReceipt = self.model[ok ? "copied" : "copyFailed"]
                    self.render()
                    NSAccessibility.post(element: self.panel, notification: .announcementRequested, userInfo: [
                        .announcement: self.copyReceipt, .priority: NSAccessibilityPriorityLevel.high.rawValue
                    ])
                }; y += 56
                if !copyReceipt.isEmpty { y = label(copyReceipt, x: gutter, y: y, width: available, size: 12, muted: true)+16 }
            }
        }
        let line = NSBox(frame: NSRect(x: 0, y: y, width: width, height: 1)); line.boxType = .separator; document.addSubview(line); y += 12
        let footer = label(model["updated"], x: gutter, y: y, width: available-64, size: 12, muted: true)
        label("macOS", x: width-gutter-58, y: y, width: 58, size: 12, muted: true); y = footer+12
        document.setFrameSize(NSSize(width: width, height: y))
        let height = min(y, (NSScreen.main?.visibleFrame.height ?? 900)-32)
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: width, height: height))
        scroll.drawsBackground = false; scroll.hasVerticalScroller = y > height; scroll.autohidesScrollers = true
        let oldTop = panel.frame.maxY
        // Assigning contentView resizes it to the old window bounds. Use the desired size,
        // not the frame AppKit has just overwritten, or taller pages lose their lower controls.
        scroll.documentView = document; panel.contentView = scroll; panel.setContentSize(NSSize(width: width, height: height))
        if panel.isVisible {
            let area = panel.screen?.visibleFrame ?? NSScreen.main!.visibleFrame
            panel.setFrameOrigin(NSPoint(x: panel.frame.minX, y: max(area.minY+12, min(oldTop-panel.frame.height, area.maxY-panel.frame.height))))
        }
    }
}
