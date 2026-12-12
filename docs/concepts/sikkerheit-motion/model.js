// Fictional snapshot, Friday of week 50. One item is a check at one customer.
const customers = [
  'Nordvik Bygg', 'Fjordlys Energi', 'Breheim Rekneskap', 'Tind Arkitektur',
  'Havbris Maritim', 'Steinvik Elektro', 'Eik Design', 'Vik & Varde',
  'Strandverk', 'Sjøholt Drift', 'Vesttun Mat', 'Lun Sjømat', 'Fjellspir',
  'Lyng Hytte', 'Skarvegg', 'Nesse Tur', 'Verksted 12', 'Breidvik Handel',
  'Trefold Interiør', 'Strandby Rør', 'Mellom Fjell', 'Tungevik Drift', 'Vår Mekanikk',
  'Eideverk', 'Nordstien', 'Heimfjord VVS', 'Bygg 24', 'Vangskogen',
  'Sundvoll Tre', 'Vestfjord Løft', 'Toppunkt', 'Hovde Regnskap', 'Spor Design',
  'Straumvik', 'Dalsøy', 'Breheim Trykk', 'Sval Media', 'Øyrane Bil', 'Blåstein', 'Nordlys Studio',
];
const pages = ['Oversikt', 'Avvikskø', 'Kunder', 'Rapporter'];
const navIcons = ['grid', 'inbox', 'building', 'file'];
const filters = ['Alle', 'Kritiske', 'Advarsler', 'Uten sak', 'Løst'];
const clientFilters = ['Alle', 'Med avvik', 'Gamle data'];
const checks = {
  'M365-002': ['Administrator mangler MFA-metode', 'En administratorkonto har ingen registrert MFA-metode.',
    'Et lekket passord kan gi tilgang til innstillinger og brukere hos kunden.',
    'Sjekk om rollen er nødvendig. Registrer en passnøkkel for kontoen hvis rollen skal beholdes.'],
  'M365-003': ['MFA kreves ikke ved pålogging', 'Det mangler et aktivt MFA-krav for alle brukere.',
    'En konto kan være utsatt selv om brukeren har registrert en ekstra metode.',
    'Kontroller hvilke kontoer som omfattes av kravet om MFA i Microsoft Entra.'],
  'M365-001': ['Brukere mangler MFA-metode', 'Det er ikke registrert en ekstra påloggingsmetode.',
    'Et lekket passord kan gi uvedkommende innsyn i e-post og filer.',
    'Avtal registrering av en ekstra metode med brukerne og kontroller at MFA kreves ved pålogging.'],
  'M365-004': ['Eldre pålogging er tillatt', 'Ingen aktiv regel blokkerer eldre påloggingsmetoder.',
    'Eldre påloggingsmetoder støtter ikke flerfaktorautentisering.',
    'Kartlegg hvilke apper som trenger moderne pålogging før eldre metoder blokkeres.'],
  'WIN-002': ['BitLocker er slått av', 'Systemdisken er ikke beskyttet med BitLocker.',
    'Ved tap av enheten kan andre få tilgang til filene på disken.',
    'Kontroller krypteringsstatusen. Følg kundens rutine for å sikre gjenopprettingsnøkkelen og aktivere BitLocker.'],
  'WIN-003': ['Antivirus er ikke aktivt', 'Agenten fant ingen aktiv antivirusbeskyttelse.',
    'Skadelige filer kan bli åpnet uten at antivirusprogrammet reagerer.',
    'Kontroller at avtalt antivirus er aktivt og at sanntidsbeskyttelsen kjører.'],
  'WIN-005': ['Brannmuren er slått av', 'En aktiv nettverksprofil mangler brannmur.',
    'PC-en kan ta imot uønskede tilkoblinger fra nettverket.',
    'Kontroller hvilken profil PC-en bruker og gjenopprett brannmuren i tråd med kundens policy.'],
  'SYS-003': ['Windows mangler oppdateringer', 'Siste sikkerhetsoppdatering er ikke registrert.',
    'Kjente feil kan fortsatt påvirke PC-en.',
    'Se etter en ventende omstart. Kontroller deretter oppdateringsstatus i Atera.'],
  'WIN-004': ['Defender har gamle signaturer', 'Signaturene ble sist oppdatert for fire dager siden.',
    'Antivirus kan gå glipp av ny skadevare.',
    'Kontroller at enheten får oppdateringer, og sjekk tidspunktet for siste signaturoppdatering.'],
  'WIN-016': ['Programvare må oppdateres', 'Nettleseren ligger én versjon bak den godkjente versjonen.',
    'Eldre versjoner kan mangle viktige rettelser.',
    'Kontroller installert versjon og oppdater via kundens vanlige kanal.'],
  'WIN-017': ['Defender mangler PUA-beskyttelse', 'Blokkering av potensielt uønskede apper er ikke aktiv.',
    'Uønskede programmer kan bli installert uten varsel.',
    'Sjekk innstillingene for potensielt uønskede apper i kundens Defender-policy.'],
};
const seed = [
  [0, 'M365-002', 'admin@nordvik.example', '12 min'],
  [1, 'M365-003', 'Hele organisasjonen', '36 min'],
  [2, 'WIN-002', 'BRE-PC03, BRE-PC07', '1 t'],
  [4, 'WIN-003', 'HAV-PC04', '2 t'],
  [0, 'WIN-005', 'NOR-PC02', '3 t', 712],
  [5, 'SYS-003', 'STE-PC01, STE-PC02', '2 d', 715],
  [1, 'SYS-003', 'FJO-PC04, FJO-PC05', '4 t'],
  [6, 'SYS-003', 'EIK-PC03', '5 t'],
  [7, 'SYS-003', 'VIK-PC04', '2 d', 716],
  [4, 'WIN-004', 'HAV-PC01', '3 t'],
  [2, 'WIN-004', 'BRE-PC09', '1 d'],
  [8, 'WIN-004', 'STR-PC04', '3 d', 713],
  [3, 'WIN-016', 'TIN-PC01, TIN-PC02', '5 t'],
  [5, 'WIN-016', 'STE-PC02', '1 d', 719],
  [7, 'WIN-016', 'VIK-PC04', '2 d'],
  [3, 'WIN-017', 'TIN-PC03', '1 d'],
  [9, 'WIN-017', 'SJØ-PC02', '2 d'],
  [8, 'WIN-017', 'STR-PC03', '3 d', 717],
];
const historySeed = [
  [0, 'WIN-003'], [1, 'WIN-005'], [5, 'WIN-002'], [4, 'WIN-004'],
  [8, 'M365-004'], [2, 'WIN-016'], [6, 'M365-003'], [7, 'WIN-017'], [9, 'WIN-004'],
];
const openedSeries = [6, 14, 10, 17, 12, 15, 9, 12];
const resolvedSeries = [4, 8, 7, 11, 6, 9, 14, 9];
const oldSources = [3, 10];
const numberOfPCs = id => 8 + (id * 7) % 5;
const sumPCs = customers.reduce((n, _, i) => n + numberOfPCs(i), 0);
const now = '10:42';
const isCloud = item => item.code.startsWith('M365');
const scope = item => {
  if (item.code === 'M365-003' || item.code === 'M365-004') return 'Hele organisasjonen';
  const count = item.subject.split(', ').length;
  return isCloud(item) ? count + (count === 1 ? ' konto' : ' kontoer') : count + (count === 1 ? ' PC' : ' PC-er');
};
const statusText = item => item.done ? 'Verifisert løst' : item.critical ? 'Kritisk' : 'Advarsel';
const fromSeed = ([org, code, subject, age, ticket], id) => ({
  id, org, code, subject, age, ticket, critical:id < 6, done:false, title:checks[code][0],
});
function sample() {
  const items = seed.map(fromSeed);
  historySeed.forEach(([org, code], i) => {
    const subject = code.startsWith('M365') ? 'Hele organisasjonen'
      : customers[org].slice(0, 3).toUpperCase() + '-PC01';
    items.push({...fromSeed([org, code, subject, ['22 min','1 t','5 t','1 d','1 d','2 d','3 d','3 d','4 d'][i]], items.length), done:true});
  });
  return {items, stale:[...oldSources]};
}
const matches = [
  () => true, f => f.critical, f => !f.critical, f => !f.ticket,
];
function selectRows(s, filter = s.filter, org = null) {
  const rows = s.items.filter(f => (org === null || org === f.org) &&
    (filter === 4 ? f.done : !f.done && matches[filter](f)));
  if (filter === 4) rows.sort((a, b) => (b.checked || 0) - (a.checked || 0));
  if (s.sortByName && s.page === 1) rows.sort((a,b) => customers[a.org].localeCompare(customers[b.org], 'nb'));
  return rows;
}
function selectCustomers(s, filter = s.customerFilter) {
  const affected = new Set(selectRows(s, 0).map(f => f.org));
  return customers.map((_, i) => i).filter(i => !filter || (filter === 1 ? affected.has(i) : s.stale.includes(i)));
}
// Published reports are independent snapshots. A new collection never rewrites them.
function report(id, month) {
  const critical = id % 4 === 0 ? 1 : 0;
  const warning = (id * 7 + (month ? 4 : 2)) % 5;
  return {critical, warning, opened:critical + warning + 1, resolved:month ? 4 + id % 4 : 1 + id % 3,
    incomplete: oldSources.includes(id), period:month ? 'November 2026' : 'Uke 49', dates:month ? '1.–30. nov. 2026' : '30. nov.–6. des. 2026'};
}
