using System.Drawing.Imaging;
using System.Text.Json;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

/// <summary>Explicit offline qualification of the actual WinForms controls. No service, tray, registry or network mutations.</summary>
internal static class UiVerification
{
    internal static int Run(string output)
    {
        if (Directory.Exists(output) || File.Exists(output)) return 80;
        Directory.CreateDirectory(output);
        var findings = new List<string>();
        TypographyVerification.Run(output, findings);
        var count = 0;
        var interactionCaptures = 0;
        foreach (var nn in new[] { false, true })
        foreach (var dark in new[] { false, true })
        foreach (var width in new[] { 320, 390, 768, 1440 })
        {
            var text = new NorwegianText(nn);
            using var card = new CardForm(text) { AllowExit = true };
            var now = DateTimeOffset.UtcNow;
            var snapshot = new LocalAgentStatus(1, now, Environment.ProcessId, "0.3.3", "active", "available", true, false, now.AddMinutes(-50), now.AddHours(-20), 1);
            foreach (var state in new[] { "healthy", "retrying", "stopped", "stale", "enrollment", "scanning" })
            {
                var sample = state switch
                {
                    "retrying" => snapshot with { Connection = "retrying" }, "stale" => snapshot with { PublishedAt = now.AddMinutes(-3) },
                    "enrollment" => snapshot with { State = "unenrolled" }, "scanning" => snapshot with { Scanning = true }, _ => snapshot,
                };
                card.SetStatus(text.Present(sample, state == "stopped" ? ServicePresence.Stopped : ServicePresence.Running, now));
                foreach (var page in Enum.GetValues<CardPage>())
                {
                    card.OpenPage(page);
                    if (page == CardPage.Help) card.ShowDiagnosticPreview();
                    card.PrepareVerification(width, dark); Application.DoEvents();
                    var name = $"{(nn ? "nn" : "nb")}-{(dark ? "dark" : "light")}-{width}-{state}-{page}";
                    if (page == CardPage.Help && !card.HasDiagnosticPreview()) findings.Add(name + ": diagnostic preview unavailable");
                    Inspect(card, name, findings);
                    InspectConcept(card,page,dark,name,findings);
                    SaveCard(card,Path.Combine(output,name+".png"));
                    if (page == CardPage.Overview && state == "healthy")
                    {
                        var buttons = new[] { "ConceptPrimaryAction", "ConceptScopeAction", "ConceptClose" }.Select(key => (CardButton)card.Controls.Find(key,true).Single()).ToArray();
                        foreach (var button in buttons) button.InspectState(true,false);
                        SaveCard(card,Path.Combine(output,name+"-Hover.png")); interactionCaptures++;
                        foreach (var button in buttons) button.InspectState(false,false);
                        buttons[0].InspectState(false,true); SaveCard(card,Path.Combine(output,name+"-Focus.png")); interactionCaptures++;
                        buttons[0].InspectState(false,false);
                    }
                    count++;
                }
                using var menu = new ConceptTrayMenu(text,_ => { },() => { });
                menu.SetStatus(text.Present(sample,state == "stopped" ? ServicePresence.Stopped : ServicePresence.Running,now));
                menu.PrepareVerification(dark); menu.Show(new Point(card.Left,card.Top)); Application.DoEvents();
                using (var image = new Bitmap(menu.Width,menu.Height))
                {
                    menu.DrawToBitmap(image,new Rectangle(Point.Empty,image.Size));
                    image.Save(Path.Combine(output,$"{(nn ? "nn" : "nb")}-{(dark ? "dark" : "light")}-{width}-{state}-Menu.png"),ImageFormat.Png);
                }
                if (menu.Width != 288*menu.DeviceDpi/96) findings.Add("Menu: concept width");
                menu.Close(); count++;
            }
            card.Close();
        }
        File.WriteAllText(Path.Combine(output, "result.json"), JsonSerializer.Serialize(new { captures = count, interactionCaptures, findings }, new JsonSerializerOptions { WriteIndented = true }));
        return findings.Count == 0 ? 0 : 1;
    }

    private static void SaveCard(CardForm card, string path)
    {
        using var image = new Bitmap(card.ClientSize.Width,card.ClientSize.Height);
        using var full = new Bitmap(card.Width,card.Height);
        card.DrawToBitmap(full,new Rectangle(Point.Empty,card.Size));
        using (var graphics = Graphics.FromImage(image))
        {
            var origin = card.PointToScreen(Point.Empty);
            graphics.DrawImage(full,new Rectangle(Point.Empty,image.Size),new Rectangle(origin.X-card.Left,origin.Y-card.Top,image.Width,image.Height),GraphicsUnit.Pixel);
        }
        image.Save(path,ImageFormat.Png);
    }

    private static void Inspect(Control parent, string name, List<string> findings)
    {
        foreach (Control control in parent.Controls)
        {
            if (!control.Visible) continue;
            var verticalScroll = parent is ScrollableControl scroll && scroll.VerticalScroll.Visible;
            if (control.Right > parent.ClientSize.Width + 1 || !verticalScroll && control.Bottom > parent.ClientSize.Height + 1 || control.Left < 0 || !verticalScroll && control.Top < 0)
                findings.Add($"{name}: bounds {control.GetType().Name} {control.Text}");
            if (control is Button && (control.Width < 24 || control.Height < 24)) findings.Add($"{name}: small target {control.Text}");
            if (control is TextBox box && box.Multiline && (box.Height < 100 || box.Text.Length == 0)) findings.Add($"{name}: missing diagnostic preview");
            if (control is CardLabel label && label.Height < label.MeasureHeight(label.Width)) findings.Add($"{name}: clipped text {label.Text}");
            if (control is CardButton button && button.Text.Length > 0 && CardPaint.TextWidth(button.Text,button.Font) > button.Width) findings.Add($"{name}: clipped button {button.Text}");
            var background = control.BackColor; var ancestor = control.Parent;
            while (background.A < 255 && ancestor is not null) { background = ancestor.BackColor; ancestor = ancestor.Parent; }
            if (!string.IsNullOrEmpty(control.Text) && control is Label or Button or TextBox && Contrast(control.ForeColor, background) < (control.Font.SizeInPoints >= 14 && control.Font.Bold ? 3 : 4.5))
                findings.Add($"{name}: contrast {control.Text}");
            Inspect(control, name, findings);
        }
    }

    private static void InspectConcept(CardForm card, CardPage page, bool dark, string name, List<string> findings)
    {
        var palette = CardPalette.Read(dark); var scale = card.DeviceDpi/96f;
        Control Find(string key) => card.Controls.Find(key,true).Single();
        if (card.FormBorderStyle != FormBorderStyle.None || card.Width > 412*scale+1) findings.Add(name+": standard window chrome or wrong compact width");
        if (Find("ConceptBrand") is not CardGlyph brand || brand.Width != Math.Round(24*scale) || brand.Kind != CardGlyphKind.Brand || brand.AccessibleName != "Vardahei IT" || brand.Fill != Color.Transparent) findings.Add(name+": company logo missing");
        if (page != CardPage.Overview) return;
        if (Find("ConceptStatusIcon") is not CardGlyph icon || icon.Width != Math.Round(44*scale) || icon.Radius != Math.Round(12*scale)) findings.Add(name+": concept status chip missing");
        if (Find("ConceptFacts") is not CardSurface facts || facts.BackColor != palette.Surface || facts.Radius != Math.Round(8*scale)) findings.Add(name+": concept facts surface missing");
        if (Find("ConceptTitle").ForeColor != palette.Ink) findings.Add(name+": title incorrectly uses status color");
        if (Find("ConceptPrimaryAction") is not CardButton { Kind:CardButtonStyle.Soft } || Find("ConceptScopeAction") is not CardButton { Kind:CardButtonStyle.Link }) findings.Add(name+": native default buttons returned");
    }

    private static double Contrast(Color first, Color second)
    {
        static double Channel(byte value) { var c = value / 255d; return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4); }
        static double Light(Color c) => 0.2126 * Channel(c.R) + 0.7152 * Channel(c.G) + 0.0722 * Channel(c.B);
        var a = Light(first); var b = Light(second);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }
}
