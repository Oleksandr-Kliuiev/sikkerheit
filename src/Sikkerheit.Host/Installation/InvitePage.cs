using System.Text;
using System.Text.Encodings.Web;

namespace Sikkerheit.Host.Installation;

/// <summary>
/// The employee page in Nynorsk with an English switch (the mockup of 2026-12-02 in the Vardahei Atlas look). Both
/// languages are in the page and the script only switches which one shows, so it reads fully without JavaScript.
/// Every value from the database or the campaign file is HTML-encoded here.
/// </summary>
public static partial class InvitePage
{
    private static readonly string[] MonthsNn =
        ["januar", "februar", "mars", "april", "mai", "juni", "juli", "august", "september", "oktober", "november", "desember"];
    private static readonly string[] MonthsEn =
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

    private static string E(string value) => HtmlEncoder.Default.Encode(value);

    /// <summary>The same text in both languages; the page shows the one of its current language.</summary>
    private static string T(string nn, string en) => $"<span data-l=\"nn\">{nn}</span><span data-l=\"en\">{en}</span>";

    private static DateTime Oslo(DateTimeOffset at)
    {
        try { return TimeZoneInfo.ConvertTime(at, TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo")).DateTime; }
        catch (TimeZoneNotFoundException) { return at.UtcDateTime; }
    }

    private static string DateNn(DateTimeOffset at) { var d = Oslo(at); return $"{d.Day}. {MonthsNn[d.Month - 1]} {d.Year}"; }
    private static string DateEn(DateTimeOffset at) { var d = Oslo(at); return $"{d.Day} {MonthsEn[d.Month - 1]} {d.Year}"; }
    private static string Time(DateTimeOffset at) => Oslo(at).ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture);

    private static string FirstName(string displayName) => displayName.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? displayName;

    private static string Shell(string body, string? basePath = null, string state = "") => $$"""
        <!doctype html>
        <html lang="nn">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="robots" content="noindex, nofollow">
        <meta name="referrer" content="no-referrer">
        <title>Installer IT-tilsynet · Vardahei IT</title>
        <link rel="stylesheet" href="/i/assets/invite.css?v=5">
        <script src="/i/assets/invite.js?v=5" defer></script>
        </head>
        <body{{(basePath is null ? "" : $" data-base=\"{basePath}\" data-state=\"{state}\"")}}>
        <header class="bar"><div class="wrap bar-row">
        <div class="brand"><img src="/i/assets/vardahei-logo.png" alt="Vardahei IT" width="140" height="32"></div>
        <div class="lang" role="group" aria-label="Språk / Language">
        <button type="button" data-lang="nn" aria-pressed="true">Nynorsk</button>
        <button type="button" data-lang="en" aria-pressed="false">English</button>
        </div></div></header>
        <main class="wrap stack">
        {{body}}
        </main>
        </body>
        </html>
        """;

    public static string Invalid(bool shortCode = false) => Shell(shortCode ? $"""
        <section class="card narrow">
        <h1>{T("Koden er ikkje gyldig", "This code is not valid")}</h1>
        <p>{T("Sjekk at du har skrive adressa nøyaktig som i SMS-en. Store og små bokstavar er det same, og bindestreken kan du hoppe over. Koden kan òg vere erstatta av ein nyare.",
              "Check that you typed the address exactly as in the text message. Upper and lower case are the same, and you may leave out the dash. The code may also have been replaced by a newer one.")}</p>
        </section>
        """ : $"""
        <section class="card narrow">
        <h1>{T("Lenkja er ikkje gyldig", "This link is not valid")}</h1>
        <p>{T("Lenkja kan vere skriven feil, eller ho er erstatta av ei nyare lenkje. Opne den nyaste e-posten frå Vardahei IT, eller kontakt oss.",
              "The link may be mistyped, or a newer link has replaced it. Open the latest e-mail from Vardahei IT, or contact us.")}</p>
        </section>
        """);

    public static string Expired(InvitationRow row, InstallCampaign campaign) => Shell($"""
        <section class="card narrow">
        <p class="eyebrow">{T("Lenkja er for gammal", "The link has expired")}</p>
        <h1>{T($"Lenkja gjaldt til {DateNn(row.ExpiresAt!.Value)}", $"The link was valid until {DateEn(row.ExpiresAt!.Value)}")}</h1>
        <p>{T("Av omsyn til tryggleiken varer lenkja berre ei stund. Be Vardahei IT om ei ny lenkje.",
              "For security the link lasts only a while. Ask Vardahei IT for a new link.")}{Phone(campaign)}</p>
        </section>
        """);

    private static string Phone(InstallCampaign campaign) => campaign.SupportPhone is { } phone
        ? " " + T($"Telefon: {E(phone)}.", $"Phone: {E(phone)}.") : "";

    public static string Active(string basePath, InvitationRow row, InstallCampaign campaign, DateTimeOffset now)
    {
        var done = row.InstalledAt is not null;
        var name = E(FirstName(row.DisplayName));
        var company = E(campaign.Name);
        var body = new StringBuilder();
        body.Append($"""
            <section class="card hero">
            <div class="hero-text">
            <p class="eyebrow">{T($"For tilsette i {company}", $"For employees of {company}")}</p>
            <h1>{T($"Hei, {name}! Installer IT-tilsynet på PC-en din", $"Hi {name}! Install IT monitoring on your PC")}</h1>
            <p class="lead">{T($"{company} har avtale med Vardahei IT om IT-drift og tryggleik. For at vi skal kunne halde PC-en din oppdatert og hjelpe deg når noko går gale, treng vi eit lite program på maskina. Det tek nokre minutt, og du treng ikkje kome innom kontoret.",
                $"{company} has an agreement with Vardahei IT for IT operations and security. To keep your PC up to date and help you when something goes wrong, we need a small program on it. It takes a few minutes, and you don’t need to come to the office.")}</p>
            """);
        if (!done)
        {
            body.Append($"""
                <div class="other-os" id="other-os" hidden>
                <p><strong>{T("Opna du lenkja på telefon eller Mac?", "Did you open the link on a phone or a Mac?")}</strong>
                {(basePath.StartsWith("/k/", StringComparison.Ordinal)
                    ? T("Skriv heile adressa frå SMS-en i adressefeltet på Windows-PC-en på jobb. Hald koden for deg sjølv.",
                        "Type the full address from the SMS into the address bar on your Windows work PC. Keep the code private.")
                    : T("Opne e-posten frå Vardahei IT på Windows-PC-en på jobb og trykk på same lenkje der. Ikkje del lenkja med andre.",
                        "Open the Vardahei IT e-mail on your Windows work PC and follow this link there. Keep the link private."))}</p>
                <a href="#help">{T("Be om hjelp", "Get help")}</a>
                </div>
                <div class="download" id="download">
                <a class="button primary" id="download-link" href="{basePath}/fil" download="{E(campaign.InstallerFileName)}">
                <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true"><path d="M10 3v10m0 0l-4-4m4 4l4-4M4 16h12" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
                {T("Last ned installasjonsfila", "Download the installer")}</a>
                <p class="hint">{T("Berre for 64-bits Windows · fila er signert av Atera Networks Ltd", "64-bit Windows only · the file is signed by Atera Networks Ltd")}</p>
                </div>
                """);
        }
        body.Append("</div>");
        body.Append(StatusBox(row, done));
        body.Append("</section>");
        if (!done)
        {
            body.Append($"""
                <section aria-labelledby="steps-h" class="stack-sm" id="steps">
                <h2 id="steps-h">{T("Slik gjer du det", "How to do it")}</h2>
                <ol class="steps">
                <li class="card step"><span class="num" aria-hidden="true">1</span><strong>{T("Last ned fila", "Download the file")}</strong>
                <span>{T("Trykk på knappen over. Sjå etter fila i Nedlastingar.", "Press the button above. Look for the file in Downloads.")}</span></li>
                <li class="card step"><span class="num" aria-hidden="true">2</span><strong>{T("Opne fila og trykk Ja", "Open the file and press Yes")}</strong>
                <span>{T("Windows spør om appen kan gjere endringar. Sjå at utgjevaren er Atera Networks Ltd, og trykk Ja.",
                         "Windows asks whether the app may make changes. Check that the publisher is Atera Networks Ltd and press Yes.")}</span></li>
                <li class="card step"><span class="num" aria-hidden="true">3</span><strong>{T("Vent nokre minutt", "Wait a few minutes")}</strong>
                <span>{T("Installasjonen går av seg sjølv og hentar det han treng frå internett. Ber Windows om omstart, gjer det når det passar deg.",
                         "The installation runs by itself and fetches what it needs from the internet. If Windows asks for a restart, do it when it suits you.")}</span></li>
                </ol>
                </section>
                """);
        }
        body.Append($"""
            <div class="row-wrap">
            <section class="card grow" aria-labelledby="what-h">
            <h2 id="what-h">{T("Kva programmet gjer", "What the program does")}</h2>
            <ul class="ticks">
            <li>{T("Viser oss maskinvare, Windows-versjon og tryggleiksinnstillingar", "Shows us hardware, Windows version and security settings")}</li>
            <li>{T("Installerer Windows-oppdateringar", "Installs Windows updates")}</li>
            <li>{T("Let ein teknikar hjelpe deg på skjermen når du ber om det", "Lets a technician help you on screen when you ask for it")}</li>
            </ul>
            </section>
            <section class="card info grow" aria-labelledby="trust-h">
            <h2 id="trust-h">{T("Er dette ekte?", "Is this genuine?")}</h2>
            <p>{T($"Ja. Lenkja er personleg for {E(row.Email)} og gjeld til {DateNn(row.ExpiresAt!.Value)}. Er du i tvil, kontakt Vardahei IT før du installerer.",
                  $"Yes. The link is personal to {E(row.Email)} and is valid until {DateEn(row.ExpiresAt!.Value)}. If in doubt, contact Vardahei IT before you install.")}{Phone(campaign)}</p>
            </section>
            </div>
            """);
        if (!done)
        {
            var helpSent = row.HelpRequestedAt is not null;
            body.Append($"""
                <section class="card" aria-labelledby="help-h" id="help">
                <h2 id="help-h">{T("Gjekk noko gale?", "Did something go wrong?")}</h2>
                <div class="ask" id="help-ask"{(helpSent ? " hidden" : "")}>
                <p>{T("Trykk på det som passar, så tek ein teknikar kontakt med deg.", "Choose what fits, and a technician will contact you.")}</p>
                <div class="buttons">
                <button type="button" class="button" data-help="admin_password">{T("Windows ber om administratorpassord", "Windows asks for an administrator password")}</button>
                <button type="button" class="button" data-help="other">{T("Noko anna gjekk gale", "Something else went wrong")}</button>
                </div>
                <p class="error" id="help-error" role="alert" hidden>{T("Det gjekk ikkje å sende. Prøv igjen om litt.", "It could not be sent. Try again in a moment.")}</p>
                </div>
                <p class="sent" id="help-sent" role="status"{(helpSent ? "" : " hidden")}>{T("Takk, vi har fått beskjeden. Ein teknikar tek kontakt med deg.",
                    "Thanks, we’ve got your message. A technician will contact you.")}</p>
                </section>
                """);
        }
        body.Append($"""<footer class="foot"><span>{T($"Vardahei IT · IT-drift for {company}", $"Vardahei IT · IT operations for {company}")}</span></footer>""");
        return Shell(body.ToString(), basePath, done ? "installed" : row.DownloadedAt is not null ? "downloaded" : "waiting");
    }

    private static string StatusBox(InvitationRow row, bool done)
    {
        var machine = E(row.MachineName ?? "");
        var at = row.InstalledAt ?? DateTimeOffset.UtcNow;
        return $"""
            <div class="status{(done ? " done" : "")}" id="status" role="status" aria-live="polite">
            <p class="eyebrow">Status</p>
            <div data-s="waiting"{(done || row.DownloadedAt is not null ? " hidden" : "")}><strong>{T("Vi ventar på PC-en din", "We’re waiting for your PC")}</strong>
            <span>{T("Sida oppdaterer seg sjølv når PC-en har meldt seg. Du kan òg lukke sida, vi ser det uansett.", "This page updates by itself when your PC checks in. You can also close it, we’ll see it anyway.")}</span></div>
            <div data-s="offline" hidden>{T("Vi får ikkje sjekka statusen. Kontroller tilkoplinga. Vi prøver igjen.", "Status unavailable. Check your connection. We will retry.")}</div>
            <div data-s="paused" hidden>{T("Automatisk oppdatering er sett på pause.", "Automatic updates have paused.")}</div>
            <div data-s="requesting" hidden>{T("Hentar installasjonsfila …", "Requesting the installer …")}</div>
            <div data-s="failed" hidden>{T("Kunne ikkje hente fila. Prøv på nytt eller be om hjelp.", "Could not fetch the file. Try again or ask for help.")}</div>
            <div data-s="expired" hidden>{T("Lenkja er ikkje gyldig lenger. Be om ei ny lenkje.", "This link is no longer valid. Ask for a new link.")}</div>
            <div data-s="downloaded"{(done || row.DownloadedAt is null ? " hidden" : "")}><strong>{T("Nedlastinga er starta", "Download started")}</strong>
            <span>{T("Sjå etter fila i Nedlastingar. Dersom ho manglar, prøv på nytt. Vi ventar på kontakt frå PC-en.", "Check Downloads and try again if the file is missing. We are waiting for the PC to check in.")}</span></div>
            <button class="button" id="status-retry" type="button" hidden>{T("Sjekk status på nytt", "Check status again")}</button>
            <div data-s="installed"{(done ? "" : " hidden")}><strong>{T("Ferdig, PC-en din er registrert", "Done, your PC is registered")}</strong>
            <span id="done-text">{(done ? T($"Vi fekk kontakt med {machine} {DateNn(at)} kl. {Time(at)}. Du treng ikkje gjere noko meir, og du kan lukke sida.",
                $"We reached {machine} on {DateEn(at)} at {Time(at)}. You don’t need to do anything else, and you can close this page.")
                : T("Vi fekk kontakt med PC-en din. Du treng ikkje gjere noko meir, og du kan lukke sida.", "We reached your PC. You don’t need to do anything else, and you can close this page."))}</span></div>
            </div>
            """;
    }
}
