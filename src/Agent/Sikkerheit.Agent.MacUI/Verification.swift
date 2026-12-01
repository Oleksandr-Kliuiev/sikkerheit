import AppKit

func verifyMacUI(output: String) -> Int32 {
    let url = URL(fileURLWithPath: output, isDirectory: true)
    if FileManager.default.fileExists(atPath: output) { return 80 }
    do { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false) } catch { return 1 }
    let card = Card(); var findings: [String] = []; var captures = 0
    for locale in ["nb", "nn"] {
        for dark in [false, true] {
            for width in [320, 390, 768, 1440] {
                for state in ["healthy", "retrying", "stopped", "stale", "enrollment", "scanning"] {
                    guard let model = App.read(locale: locale, sample: state) else { findings.append("model failed"); continue }
                    card.model = model; card.dark = dark; card.requestedWidth = CGFloat(min(width, 412))
                    for page in ["status", "scope", "help"] {
                        card.page = page; card.preview = page == "help"; card.render()
                        let name = "\(locale)-\(dark ? "dark" : "light")-\(width)-\(state)-\(page)"
                        if let scroll = card.panel.contentView as? NSScrollView {
                            let expected = min(card.document.frame.height, (NSScreen.main?.visibleFrame.height ?? 900)-32)
                            if abs(scroll.frame.height-expected) > 1 || scroll.contentView.bounds.height < card.document.frame.height-1 && !scroll.hasVerticalScroller {
                                findings.append(name + ": window viewport clips document")
                            }
                        } else { findings.append(name + ": missing viewport") }
                        for label in card.labels {
                            if label.frame.width <= 0 || label.frame.height < ceil(label.font!.ascender-label.font!.descender) {
                                findings.append(name + ": clipped label " + label.stringValue)
                            }
                        }
                        guard let bitmap = card.document.bitmapImageRepForCachingDisplay(in: card.document.bounds) else { findings.append(name + ": no bitmap"); continue }
                        card.document.cacheDisplay(in: card.document.bounds, to: bitmap)
                        if state == "healthy" && page == "status" {
                            let scale = CGFloat(bitmap.pixelsWide)/card.document.bounds.width
                            let gutter: CGFloat = card.document.bounds.width < 360 ? 16 : 24
                            func inkCentre(_ x: CGFloat, _ width: CGFloat) -> CGFloat? {
                                var top = bitmap.pixelsHigh, bottom = -1
                                let bg = card.background.usingColorSpace(.sRGB)!
                                for y in 0..<Int(48*scale) {
                                    for pixelX in Int(x*scale)..<Int((x+width)*scale) {
                                        guard let pixel = bitmap.colorAt(x: pixelX, y: y)?.usingColorSpace(.sRGB) else { continue }
                                        let distance = abs(pixel.redComponent-bg.redComponent)+abs(pixel.greenComponent-bg.greenComponent)+abs(pixel.blueComponent-bg.blueComponent)
                                        if pixel.alphaComponent > 0.5 && distance > 0.4 { top = min(top, y); bottom = max(bottom, y) }
                                    }
                                }
                                return bottom < top ? nil : CGFloat(top+bottom+1)/2/scale
                            }
                            if let symbol = inkCentre(gutter, 24), let word = inkCentre(gutter+32, 150) {
                                if abs(symbol-word) > 1 { findings.append(name + ": logo/wordmark optical centres differ") }
                            } else { findings.append(name + ": missing company header artwork") }
                        }
                        do { try bitmap.representation(using: .png, properties: [:])!.write(to: url.appendingPathComponent(name + ".png")); captures += 1 } catch { findings.append(name + ": save failed") }
                    }
                }
            }
        }
    }
    do { try JSONSerialization.data(withJSONObject: ["captures": captures, "findings": findings], options: [.prettyPrinted]).write(to: url.appendingPathComponent("result.json")) } catch { return 1 }
    return findings.isEmpty && captures == 288 ? 0 : 1
}
