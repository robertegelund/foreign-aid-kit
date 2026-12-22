# Foreign Aid Kit

Foreign Aid Kit viser hvor mye offisiell utviklingshjelp (ODA) Norge har gitt til hvert land i Afrika, Asia, Amerika (Latin-Amerika og Karibia) og Europa, basert på tall fra OECD. Målet er å gjøre bistand mer gjennomsiktig. Appen er på engelsk.

Live: <https://robertegelund.github.io/foreign-aid-kit/>

## Funksjoner

- **Kontinenter:** Afrika, Asia, Amerika og Europa har hver sin side (`/continent/america` osv.) med Norges totale bistand og andel av all bistand fra DAC-landene. Europa står sist i alle lister, siden Norge gir minst dit.
- **Kart (Mapbox):** naviger fritt, hold musepekeren over et land for å markere det, og klikk for å se tallene. Kartet kan også styres med tastatur (piltaster og pluss/minus) og har zoomknapper.
- **Tilpasset zoom:** et valgt kontinent vises så stort som mulig til venstre for statistikkboksen (over den på mobil), og et valgt land vises i sin helhet, sentrert i den ledige delen av kartet. Tilpasningen bruker landenes faktiske grenser, ikke en firkant rundt dem (`src/lib/fit.js`), så kontinentet kan gli forbi verktøylinjen og boksen uten at noen grense skjæres av.
- **Ingen synlige rullefelt:** bokser som er for høye for skjermen ruller fortsatt med mus, berøring og tastatur, men viser en uttoning i kanten der det er mer innhold i stedet for et rullefelt.
- **Landliste:** alle land kan velges fra en liste gruppert per kontinent (listeikonet), så alt innhold kan nås uten mus.
- **Egen side per land** (`/country/kenya` osv.): totalt beløp, Norges andel og en tidsserie. Sidene kan deles og lenkes til direkte.
- **Graf med datatabell:** linjegrafen har en tabell under seg med alle verdier.
- **Universell utforming:** laget for WCAG 2.1 AA (kravet for norsk offentlig sektor), med hopp-lenke, synlig tastaturfokus, responsivt oppsett ned til 320 px og redusert bevegelse når brukeren har bedt om det.

## Teknologi

| Del       | Teknologi                                                                        |
| --------- | -------------------------------------------------------------------------------- |
| Rammeverk | SvelteKit 3 (Svelte 5) med `adapter-static`; alle sider forhåndsrendres ved bygg |
| Kart      | Mapbox GL JS 3 (npm), lastes først etter at siden er vist                        |
| Graf      | Egen SVG-komponent (`src/lib/components/AidChart.svelte`)                        |
| Data      | OECD DAC2A via SDMX-API, hentet ved bygg til `src/lib/data/aid.json`             |
| Hosting   | GitHub Pages via GitHub Actions                                                  |
| Test      | Playwright og axe-core                                                           |

Besøkende henter ingen data fra OECD. Tallene ligger i HTML-en, og siden fungerer selv om kartet ikke laster.

## Kom i gang

Krever Node.js 22.17 eller nyere.

```bash
npm install
cp .env.example .env   # fyll inn MAPBOX_API_KEY
npm run dev
```

| Kommando             | Hva den gjør                                                                  |
| -------------------- | ----------------------------------------------------------------------------- |
| `npm run dev`        | Utviklingsserver                                                              |
| `npm run build`      | Bygger statiske filer til `build/`                                            |
| `npm run preview`    | Serverer bygget lokalt                                                        |
| `npm run fetch-data` | Henter ferske tall fra OECD til `src/lib/data/aid.json`                       |
| `npm run check`      | Typesjekk med svelte-check                                                    |
| `npm test`           | Playwright-tester med axe (bygger med falsk Mapbox-token og stubbet kartstil) |

Uten `MAPBOX_API_KEY` bygges siden likevel. Da vises en melding om at kartet ikke kunne lastes, og landlisten fungerer som før.

## Utviklingsmiljø (Docker)

Krever Docker med Compose (for eksempel Docker Desktop). Lag `.env` fra `.env.example` først hvis kartet skal vises. Docker brukes bare til lokal utvikling; produksjon bygges og publiseres av GitHub Actions (se [Deploy](#deploy)).

| Kommando                                                       | Hva den gjør                                               |
| -------------------------------------------------------------- | ---------------------------------------------------------- |
| `docker compose up --build web`                                | Utviklingsserver med hot reload på <http://localhost:5174> |
| `docker compose run --rm web npm run fetch-data`               | Henter ferske OECD-tall                                    |
| `docker compose down -v` og så `docker compose up --build web` | Ny `node_modules` etter endringer i `package.json`         |

- I VS Code kan du i stedet velge «Dev Containers: Reopen in Container». `.devcontainer/devcontainer.json` bruker samme container, og utviklingsserveren starter på <http://localhost:5174>.
- `web` (containeren `foreign-aid-kit-web`, imaget `foreign-aid-kit-web:dev`) monterer repoet inn i containeren, så endringer vises med en gang. `node_modules` og `.svelte-kit` ligger i navngitte volumer (`foreign-aid-kit_node-modules` og `foreign-aid-kit_svelte-kit-cache`), ikke på maskinen din, og Vite poller etter filendringer fordi endringer fra Windows ikke alltid når frem til containeren.
- Containeren kjører som vanlig bruker (ikke root), og porten er bare åpen på `localhost`. Porten er fast, 5174, også med `npm run dev` uten Docker. De tre lokale prosjektene har faste, ulike porter: psych-finder 5173 (API 8000, database 5432), flokken-var 8888 (livereload 35729) og foreign-aid-kit 5174. Er 5174 opptatt, stopper Vite med en feilmelding i stedet for å velge en annen port.
- Vil du se produksjonsbygget lokalt, kjør `npm run build && npm run preview` (med `BASE_PATH=/foreign-aid-kit` for å etterligne GitHub Pages).

## Tester

Alle tester kjøres i GitHub Actions ([test.yml](.github/workflows/test.yml)) ved push til `master` og for hver pull request. En branch uten pull request kan testes for hånd (Actions → Test → Run workflow).

| Steg                                | Type              | Hva det sjekker                                                                                 |
| ----------------------------------- | ----------------- | ----------------------------------------------------------------------------------------------- |
| `npm audit`                         | Standard          | Kjente sårbarheter i avhengigheter                                                              |
| `npm run check`                     | Standard          | Typesjekk med svelte-check                                                                      |
| `npm test` (`tests/data.test.js`)   | Prosjektspesifikk | At OECD-tallene og landgrensene som sidene bygges fra er gyldige                                |
| `npm test` (`tests/fit.test.js`)    | Prosjektspesifikk | Zoom-tilpasningen av kontinenter og land                                                        |
| `npm test` (`tests/app.test.js`)    | Prosjektspesifikk | Sider, kart, tastaturbruk, oppsett ned til 320 px og axe (WCAG 2.1 AA), på desktop og mobil     |
| `npm test` (`tests/wcag.test.js`)   | Standard (UU)     | axe på alle 175 sider, synlig tastaturfokus (2.4.7) og økt tekstavstand (1.4.12)                |
| `npm test` (`tests/seo.test.js`)    | Prosjektspesifikk | `noindex`, tittel, beskrivelse og lenker på alle sider, og at oppsettet ikke hopper ved lasting |
| `npm run lint`                      | Standard          | Formatering (Prettier) og kodekvalitet (ESLint). `npm run format` retter formateringen          |
| `npm test` (`tests/visual.test.js`) | Prosjektspesifikk | Skjermbilder av kartet (forside, Afrika, Amerika, Kenya) mot lagrede bilder                     |
| `npm run fetch-data`                | Prosjektspesifikk | At OECD-API-et fortsatt svarer i formatet siden forventer (gir bare advarsel)                   |
| Docker                              | Standard          | At utviklingscontaineren bygger og serverer siden                                               |

Andre arbeidsflyter:

- **Dependency review** ([dependency-review.yml](.github/workflows/dependency-review.yml)) stopper pull requests som legger til avhengigheter med kjente sårbarheter.
- **Lenkesjekk** ([links.yml](.github/workflows/links.yml)) sjekker eksterne lenker den 5. hver måned og lager et issue hvis noen er brutt.
- **Update screenshots** ([update-screenshots.yml](.github/workflows/update-screenshots.yml)) lager nye skjermbilder for den visuelle testen. Kjør den på branchen (Actions → Update screenshots → Run workflow) når kartet skal se annerledes ut. Den committer bildene til branchen, men den committen starter ikke testene på nytt: push en ny commit, eller start Test for hånd, for å se at den visuelle testen er grønn. Hvis den visuelle testen feiler, ligger forventet bilde, nytt bilde og forskjellen i artefaktet `playwright-traces`.

Testene kjøres ikke i Docker. Det som ikke kan sjekkes automatisk, som en visuell vurdering med øyne av kartet med ekte Mapbox-token, gjøres lokalt med `web` eller i Claude Code.

## Universell utforming

Målet er WCAG 2.1 nivå A og AA, som er kravet [Uutilsynet](https://www.uutilsynet.no/) håndhever for offentlig sektor. axe kjøres med taggene `wcag2a`, `wcag2aa`, `wcag21a` og `wcag21aa` (`tests/helpers.js`).

Automatiske tester finner bare en del av feilene. Dette må vurderes manuelt, for eksempel med NVDA eller VoiceOver, før større endringer slippes:

- **1.1.1 Ikke-tekstlig innhold:** at alt-tekster og kartets tilgjengelige navn er meningsfulle, ikke bare at de finnes.
- **1.3.1 og 1.3.2 Struktur og rekkefølge:** at overskrifter, lister og lesrekkefølge gir mening med skjermleser.
- **1.4.1 Bruk av farge og 1.4.11 Kontrast for ikke-tekstlig innhold:** fargene på kartet og grafen. axe kan ikke lese canvas.
- **1.4.3 Kontrast:** landnavn og annen tekst som tegnes i kartet.
- **1.4.13 Innhold ved hover eller fokus:** markeringen når musepekeren holdes over et land.
- **2.1.1 Tastatur og 2.4.3 Fokusrekkefølge:** at alt kartet kan, også kan gjøres med tastatur og landlisten, i en logisk rekkefølge.
- **2.4.6 Overskrifter og ledetekster:** at de beskriver innholdet.
- **2.5.1 Pekerbevegelser:** at klyping og dra i kartet har alternativer (zoomknapper og landliste).
- **4.1.3 Statusbeskjeder:** at skjermlesere får beskjed når kartet ikke kan lastes.

## Synlighet i søkemotorer og ytelse

Siden er foreløpig **ikke** synlig i søkemotorer: `src/app.html` har `<meta name="robots" content="noindex">` på alle sider. Lighthouse trekker derfor SEO-poeng for «is-crawlable», og det er tilsiktet. For å gjøre siden søkbar, slett den linjen i `src/app.html` og den tilhørende sjekken i `tests/seo.test.js`.

- Ikke blokker siden i en `robots.txt`: søkemotoren må kunne lese siden for å se `noindex` ([Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing)). Filen virker uansett bare fra roten av domenet, ikke under `/foreign-aid-kit/`.
- Hver side har egen tittel, beskrivelse og kanonisk adresse, og landlisten ligger i HTML-en, så søkemotorer finner alle landsidene via lenker. Et nettstedskart trengs ikke for så få, internt lenkede sider ([Google](https://developers.google.com/search/docs/crawling-indexing/sitemaps/overview)).
- Oppsettet på mobil styres av CSS, ikke JavaScript, så siden ikke hopper når skriptet starter (Cumulative Layout Shift). `tests/seo.test.js` sjekker dette.

## Mapbox-token

Tokenet havner i nettleserkoden uansett, så det er ikke hemmelig. Beskytt det slik:

1. Lag et eget **public token** (`pk.`) for denne appen i Mapbox-kontoen, med bare offentlige scopes. Ikke bruk standard-tokenet; det kan ikke begrenses.
2. Begrens tokenet til `https://robertegelund.github.io/foreign-aid-kit/` og `http://localhost:5174` (URL-restriksjoner).
3. Legg det inn som repository-secret `MAPBOX_API_KEY` (Settings → Secrets and variables → Actions).

Se [Mapbox: How to use Mapbox securely](https://docs.mapbox.com/help/dive-deeper/how-to-use-mapbox-securely/).

## Deploy

[.github/workflows/deploy.yml](.github/workflows/deploy.yml) bygger og publiserer til GitHub Pages ved hver push til `master`, og i tillegg den 3. hver måned for å hente nye OECD-tall. Hvis OECD-API-et ikke svarer, bygges siden fra tallene som ligger i repoet. Testene er beskrevet under [Tester](#tester).

## Data

- Kilde: OECD, DAC2A «Aid (ODA) disbursements to countries and regions», målt som utbetalinger i løpende USD.
- «Norges andel av verdens bistand til et kontinent» er Norges sum delt på summen fra alle DAC-giverland samlet, over Norges egne år. For et land er andelen målt mot Norges sum til hele kontinentet.
- Landgrenser: [Natural Earth](https://www.naturalearthdata.com/) 1:50m (public domain, `ne_50m_admin_0_countries`), koordinater avrundet til tre desimaler, samlet i `static/data/countries.geojson` med OECD-kode og kontinent per land. Landutvalget er det samme som før, så små stater som Singapore, Malta og Maldivene er ikke med (de mangler i OECD-uttrekket som er lagret i repoet).
- Resten av verden (USA, Canada, Grønland, Oseania, Antarktis og småstater som ikke er med i appen) ligger også i filen, merket `other: true`, slik at kartet kan dempe alt utenfor det aktive kontinentet. Disse landene er ikke klikkbare og vises ikke i landlisten. Store land utenfor de fire kontinentene bruker 1:110m for å holde filen liten.
- Amerika er OECD-regionen «America» (kode `A`): de 34 mottakerlandene i Latin-Amerika og Karibia. Bahamas og Montserrat har ingen bistand fra Norge i OECD-tallene. USA, Canada og Grønland er ikke mottakerland og dempes sammen med resten av verden.
- Kontinent følger Natural Earth, bortsett fra Türkiye og Kypros, som OECD regner til Europa.
- Land uten OECD-kode (Vest-Sahara, Somaliland) og land som ikke er bistandsmottakere (f.eks. Tyskland) viser «ingen data».
