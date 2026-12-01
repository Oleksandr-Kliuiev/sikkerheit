namespace Sikkerheit.Host.Reports;

/// <summary>
/// Labels of snapshot v11 (owner decision 2026-11-25): the reports are made without a person, so they name no technician and no Atera
/// ticket. A «key@11» replaces «key» from v11 on; v9 and v10 keep their wording and bytes. The other keys are new in v11: the month
/// told at its end, and a month whose monitoring started in its middle.
/// </summary>
internal static class AutomaticReportTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        // New in v11.
        ["paper.dataAt.month"] = ("Status per {date}, laget {at}", "Status per {date}, laga {at}", "Status as of {date}, made {at}"),
        ["paper.dataAt.monthSentence"] = ("Tallene viser status ved utgangen av {month}; rapporten ble laget {at}.",
            "Tala viser status ved utgangen av {month}; rapporten vart laga {at}.",
            "The numbers show the status at the end of {month}; the report was made {at}."),
        ["paper.m.partial"] = ("Overvåkingen startet {date}, så rapporten dekker ikke hele {month}.",
            "Overvakinga starta {date}, så rapporten dekkjer ikkje heile {month}.",
            "Monitoring started on {date}, so the report does not cover all of {month}."),
        ["paper.m.fig.critFrom"] = ("Overvåket fra {date}", "Overvaka frå {date}", "Monitored from {date}"),
        ["paper.m.silent.noneFrom"] = ("Siden {date} har alle PC-er sendt ferske data.", "Sidan {date} har alle PC-ar sendt ferske data.", "All PCs have sent fresh data since {date}."),
        ["paper.ev.mfa.allFrom"] = ("MFA ved pålogging: kontrollen var i orden hver dag fra {date}, da overvåkingen startet.",
            "MFA ved innlogging: kontrollen var i orden kvar dag frå {date}, då overvakinga starta.",
            "MFA at sign-in: the check was in order every day from {date}, when monitoring started."),
        ["paper.ev.mfa.partFrom"] = ("MFA ved pålogging: i orden {days} dager fra {date}, da overvåkingen startet.",
            "MFA ved innlogging: i orden {days} dagar frå {date}, då overvakinga starta.",
            "MFA at sign-in: in order {days} days from {date}, when monitoring started."),

        // Replacements: no technician, no Atera.
        ["paper.guide.w.fixed@11"] = ("borte, og bekreftet av en ny innsamling. Det står om det ble rettet eller løste seg selv.",
            "borte, og stadfesta av ei ny innsamling. Det står om det vart retta eller løyste seg sjølv.",
            "gone, and confirmed by a new collection. It says whether it was fixed or resolved by itself."),
        ["paper.w.fixed.sub@11"] = ("Borte, og bekreftet av en ny innsamling. Det står om det ble rettet eller løste seg selv.",
            "Borte, og stadfesta av ei ny innsamling. Det står om det vart retta eller løyste seg sjølv.",
            "Gone, and confirmed by a new collection. It says whether it was fixed or resolved by itself."),
        ["paper.w.new.sub@11"] = ("Funnet denne uken. Hver rad sier neste steg.", "Funne denne veka. Kvar rad seier neste steg.", "Found this week. Each row says the next step."),
        ["paper.w.fig.improved@11"] = ("{tech} rettet, {self} løste seg selv", "{tech} retta, {self} løyste seg sjølv", "{tech} fixed, {self} resolved by themselves"),
        ["paper.w.fixed.unattributed@11"] = ("rettet", "retta", "fixed"),
        ["paper.limits.excluded@11"] = ("Ikke med i denne utgaven: {names}. Si fra til oss hvis dere vil ha det med.",
            "Ikkje med i denne utgåva: {names}. Sei frå til oss om de vil ha det med.",
            "Not in this edition: {names}. Let us know if you want it included."),
        ["paper.m.hl.both@11"] = ("{tech} ble rettet i {month}, og {self} løste seg selv.", "{tech} vart retta i {month}, og {self} løyste seg sjølv.",
            "Fixed in {month}: {tech}; {self} more resolved by themselves."),
        ["paper.m.hl.tech@11"] = ("{tech} ble rettet i {month}.", "{tech} vart retta i {month}.", "Fixed in {month}: {tech}."),
        ["paper.m.hl.self@11"] = ("{self} løste seg selv i {month}.", "{self} løyste seg sjølv i {month}.", "Resolved by themselves in {month}: {self}."),
        ["paper.m.fig.fixed@11"] = ("Rettet", "Retta", "Fixed"),
        ["paper.m.fig.fixedSub@11"] = ("+ {n} løste seg selv", "+ {n} løyste seg sjølv", "+ {n} resolved by themselves"),
        ["paper.m.done.tech@11"] = ("Rettet", "Retta", "Fixed"),
        ["paper.m.done.self.sub@11"] = ("Uten at noen måtte gjøre noe, for eksempel ved en Windows-oppdatering. En ny innsamling bekreftet det.",
            "Utan at nokon måtte gjere noko, til dømes ved ei Windows-oppdatering. Ei ny innsamling stadfesta det.",
            "Without anyone having to act, for example through a Windows update. A new collection confirmed it."),
        ["paper.ask.silent.next@11"] = ("Gi oss beskjed, så oppdaterer vi oversikten.", "Gi oss beskjed, så oppdaterer vi oversikta.", "Let us know, and we will update the overview."),
        ["paper.ask.reply@11"] = ("Svar på e-posten med rapporten, eller ta kontakt med oss.", "Svar på e-posten med rapporten, eller ta kontakt med oss.",
            "Reply to the email with the report, or contact us."),
        ["paper.m.onRequest.one@11"] = ("Vi kan vise den på forespørsel.", "Vi kan vise han på førespurnad.", "We can show it on request."),
        ["paper.m.onRequest.other@11"] = ("Vi kan vise dem på forespørsel.", "Vi kan vise dei på førespurnad.", "We can show them on request."),
        ["paper.ev.lead.none@11"] = ("Faktaene under kan brukes som dokumentasjon, for eksempel når forsikringsselskapet spør om MFA, oppdateringer og kryptering. Vi kan sende den daglige oversikten og det tekniske vedlegget på forespørsel.",
            "Fakta under kan brukast som dokumentasjon, til dømes når forsikringsselskapet spør om MFA, oppdateringar og kryptering. Vi kan sende den daglege oversikta og det tekniske vedlegget på førespurnad.",
            "The facts below can be used as documentation, for example when the insurer asks about MFA, updates and encryption. We can send the daily overview and the technical appendix on request."),
        ["paper.ap.note.unattributed@11"] = ("Rettet", "Retta", "Fixed"),
    };
}
