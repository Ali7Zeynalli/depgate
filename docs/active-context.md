# Active context

## Son Sessiya

## 2026-12-31 — BUG FIX: paketin yeni zəifliyi qəbulu bitirir, fayllardakı adlar işarələnir, 0.25.0

- **Tapşırıq:** əvvəlki sessiyadan qalan iki problem düzəldilsin, budaq `main`-ə merge olunsun.
- **Branch:** `feat/accept-every-finding`, lokal `main`-ə merge olunub, `VERSION` 0.25.0. Push istifadəçidədir və buraxılışı o başladır.
- **Kök səbəb 1:** paket tapıntısının açarı yalnız ad və versiyadır, ona görə qəbuldan sonra tapılan zəiflik də qəbul edilmiş sayılırdı. Açar dəyişmədi (köhnə `depgate-accept.json` faylları işləyir), qəbula bilinən zəifliklərin siyahısı əlavə olundu.
- **Kök səbəb 2:** «…» işarəsi yalnız paket müəllifinin və advisory-nin mətninə qoyulurdu; klonlanmış layihənin öz faylları etibarlı sayılırdı.
- **Qərar:** siyahısı və `at` tarixi olmayan qəbul bitmə tarixinə qədər qüvvədə qalır. Sərt qayda yeniləmədən sonra 0.24.0-ın bütün qəbullarını səbəbsiz açardı: onun hesabatlarında `published` yoxdur.
- **Yoxlanıb:** testlər əvvəl düşən, sonra keçən vəziyyətdə; mutasiyalar; race; Go 1.26; əsl OSV/npm ilə qəbul, köhnə qəbul, komanda faylı və `--ci`.

## 2026-12-31 — FEATURE: riski qəbul etmək hər tapıntıda

- **Tapşırıq:** "Riski qəbul et" düyməsi yalnız paketlərdə idi; Docker, veb server, Node.js və quraşdırma tapıntılarına da əlavə olunsun, hər biri ayrıca.
- **Branch:** `feat/accept-every-finding`, 0.25.0-dadır
- **Nəticə:** bitib. Testlər əvvəl düşən (red), sonra keçən (green) vəziyyətdə görülüb; real serverdə qəbul, geri alma, image teqinin dəyişməsi, tarixçə, MCP və `--ci` yoxlanıb.
- **Qərar:** açar = qayda + dərəcə + repo kökündən yol + servis + qısa hash. Hash-ə tapıntının bütün ifadəsi (`RUN`-ın bütün sətirləri, YAML bloku, nginx/Caddy direktivi və içində olduğu bloklar) və faktları (zəiflik id-ləri, sirrin adı, çatışmayan başlıqlar) düşür. Sirr qaydalarında dəyər düşmür, yalnız ad düşür (açarlar komanda faylında paylaşılır). Eyni ifadə faylda təkrar olanda `~1/2` nömrəsi alır: sayı dəyişəndə hamısı yenidən açılır.

- **Avtomatik təhlükəsizlik yoxlaması:** yeni kodda dörd raundda qeydlər tapdı, hamısı bağlanıb (aşağıdakı cədvəlin son 4 sətri). Heç biri buraxılmış versiyada olmayıb.
- **Qərar:** `RUN` kimi ifadələrdən parolu regex ilə silmək sınandı və çıxarıldı: hər qayda ya parolun qalığını buraxırdı, ya da dəyişən kodu gizlədirdi (`TOKEN="$(curl … | sh)"`, `AUTH_HOST=…`). İndi bütün mətn hash-lənir. Fayl parolun açıq yazıldığı repo-dadır; repo-suz sınamaq üçün ifadənin qalan mətni hərfi-hərfinə bilinməlidir. Sirr qaydalarında (`ENV`/`ARG`/compose) yalnız ad hash-lənir.

## 2026-12-31 — BUG FIX: "yoxlanmadı" ≠ "təmizdir", nginx siyahısı, prompt injection

- **Tapşırıq:** "yoxlanmadı" ilə "təmizdir" fərqləndirilsin (`--ci`, `check_package`, `complete_task`, tarixçə, UI); sonra Go versiyası yenilənsin; nginx siyahısı və AI prompt-larındakı işarəsiz kənar mətn düzəldilsin; qalan problemlər də düzəldilib `main`-ə merge olunsun.
- **Branch:** `fix/unchecked-is-not-clean`, `main`-ə merge olunub və 0.24.0 ilə buraxılıb
- **Nəticə:** düzəliş bitib, testlər əvvəl düşən (red), sonra keçən (green) vəziyyətdə görülüb.
- **Kök səbəb:** mənbə xətaları yalnız `errors` siyahısına düşürdü və ya udulurdu; hökm verən yerlər isə təkcə tapıntılara baxırdı. Tapıntı yoxdursa, "təmiz" sayılırdı.

## Son Dəyişikliklər

| Tarix | Dəyişiklik | Fayllar | Səbəb |
|---|---|---|---|
| 2026-12-31 | Hesabatda yeni `unchecked` siyahısı: `packages`, `node`, `docker`, `server`, `setup`. Əvvəl: belə məlumat yox idi | `internal/report/report.go:128`, `internal/scan/scan.go:105` | Hökm verən hər yer eyni mənbədən bilsin |
| 2026-12-31 | Mənbə xətaları qaytarılır. Əvvəl: `images.Check`, `webserver.Versions` və `sources.Node` onları udurdu | `internal/images/images.go`, `internal/webserver/versions.go`, `internal/sources/node.go`, `internal/decide/decide.go` | Səbəb görünsün |
| 2026-12-31 | `--ci`: paketlər yoxlanmayıbsa exit 2. Əvvəl: 0 | `main.go:497` | CI yalandan yaşıl olurdu |
| 2026-12-31 | `check_package`: `UNKNOWN`, versiya təklif olunmur. Əvvəl: `OK` | `internal/decide/check.go:179` | Agent yoxlanmamış paketi quraşdırırdı |
| 2026-12-31 | `complete_task`: `NOT VERIFIED`, tapşırıq açıq qalır. Əvvəl: `VERIFIED` | `internal/mcp/work.go:348` | Yoxlama olmadan təsdiq verilirdi |
| 2026-12-31 | Tarixçə əvvəlki tapıntıları açıq saxlayır. Əvvəl: "düzəldi" yazırdı | `internal/history/history.go:149` | Statistika və qrafiklər yalan olurdu |
| 2026-12-31 | UI: "Tam yoxlanmadı" vəziyyəti və səbəb qutusu. Əvvəl: "Qaydasındadır" | `internal/web/ui/app.js:1242`, `internal/web/ui/style.css` | İstifadəçi yalan sakitlik görürdü |
| 2026-12-31 | Go 1.24 → 1.27 (qurma), `go.mod` minimumu 1.24 → 1.26 | `go.mod`, `Dockerfile`, `.github/workflows/{ci,accuracy,release}.yml` | 1.24-ün dəstəyi bitib; `govulncheck` 1.24.13 ilə 30 boşluq göstərirdi, 1.27.5 ilə 0 |
| 2026-12-31 | nginx siyahısı `<li>` qeydləri ilə oxunur, sətir adına görə tanınır. Əvvəl: hər qeyd `Severity:` sətri ilə tapılırdı. Canlı səhifə: 85 qeyddən 0 → 80 (4 `nginx/Windows`, 1 `all` qəsdən kənarda); `nginx:1.25.3` üçün 0 → 45 zəiflik | `internal/sources/nginx.go:54` | nginx.org `Severity:` sətirlərini çıxarıb |
| 2026-12-31 | Ciddiliyi yazılmayan nginx qeydi `medium` sayılır. Əvvəl: `low` olardı və siyahıdan düşərdi | `internal/webserver/versions.go:113` | `sources.SeverityLevel`-dəki qayda ilə eyni: naməlum gizlədilmir |
| 2026-12-31 | Paket müəllifinin və advisory yazanın mətni tapıntıya artıq «…» ilə yazılır: `deprecated`, repo linki, nginx/Caddy advisory başlığı; `check_package`-də `engines.node` də. Əvvəl: xam mətn; repo linkindəki sətir sonu agentin planına başlıq sala bilirdi | `internal/report/report.go:438`, `internal/decide/check.go:176`, `internal/decide/update.go:34`, `internal/decide/vuln.go:560`, `internal/webserver/versions.go`, `internal/mcp/tools.go:709` | Prompt injection; mənbədə işarələnir ki, MCP, UI və CLI eyni mətni alsın |
| 2026-12-31 | UI-nın AI prompt-unda advisory başlığı, paket təsviri, release qeydləri və Node.js advisory başlığı «…» ilə yazılır, 7-ci qayda işarəni izah edir. Əvvəl: xam mətn, sətir sonu prompt-a yeni başlıq salırdı | `internal/web/ui/app.js:197`, `internal/web/ui/app.js:2519` (`asData`) | Prompt injection |
| 2026-12-31 | npm-in cavab vermədiyi versiya sayılır və paketlər "yoxlanmadı" olur. Əvvəl: 404-dən başqa xəta səssiz ötürülürdü | `internal/decide/decide.go:244` | "npm bu versiyanı götürüb" zərərli paketin ilk əlamətidir |
| 2026-12-31 | nginx boşluqlarının ciddiliyi cve.org qeydindən oxunur, ən ciddilər öndədir. Əvvəl: hamısı `medium`. `nginx:1.25.3`: `medium` → `high`. Bal yoxdursa `medium`; cve.org susanda tapıntının mətnində yazılır | `internal/sources/cve.go` (`CVESeverity`), `internal/webserver/versions.go` (`addSeverity`) | nginx.org ciddilik yazmır; 84 CVE-dən 61-nin balı cve.org-dadır (qalanı köhnədir) |
| 2026-12-31 | Yarımçıq skan 15 dəqiqədən sonra təkrarlanır, hər uğursuzluqda gözləmə ikiqat artır (hədd: seçilmiş interval). Başqa DepGate versiyasının hesabatı dərhal yenilənir (yeni sahə `projects[].tool`). Əvvəl: hər ikisi tam interval gözləyirdi | `internal/app/auto.go:72`, `internal/report/report.go` | Mənbə qayıdanda nəticə tez tamamlansın; pozuq lockfile sonsuz skan yaratmasın |
| 2026-12-31 | npm hesab adları «…» ilə yazılır | `internal/decide/vuln.go:557` | Prompt injection |
| 2026-12-31 | Mənbə xətası banner-i və "Sistem" kartı uzun URL-i sındırır. Əvvəl: 390px ekranda səhifə 1177px idi, indi sığır | `internal/web/ui/style.css:455` | Mobil |
| 2026-12-31 | UI üçün avtomatik test: `app.js` Node.js-də, saxta DOM üzərində işləyir (4 test). Əvvəl: yox idi | `internal/web/ui_test.go`, `internal/web/testdata/ui_test.mjs` | UI səhvləri `go test`-də görünsün |
| 2026-12-31 | Docker, veb server, Node.js və quraşdırma tapıntılarının açarı (`key`) və qəbul işarəsi (`accepted`) var. Əvvəl: yalnız paket tapıntılarında | `internal/scan/keys.go`, `internal/report/risks.go`, `internal/store/accept.go` | Hər tapıntı ayrıca qəbul edilə bilsin |
| 2026-12-31 | Tarixçə qəbul edilmiş tapıntını saymır və `accepted` yazır. Əvvəl: belə hal yox idi, siyahıdan çıxan hər şey "düzəldi" sayılırdı | `internal/history/history.go` (`FromProject`, `keepOpen`) | Statistika yalan olmasın |
| 2026-12-31 | Agent tapşırıqları, plan, image xəbərləri və CLI xülasəsi qəbul edilmişləri çıxarır, `project_status` onları səbəbi ilə sadalayır | `internal/mcp/work.go`, `internal/mcp/tools.go`, `internal/news/news.go`, `internal/app/auto.go`, `main.go` | Agent istifadəçinin qəbul etdiyinə toxunmasın |
| 2026-12-31 | UI: hər tapıntıda düymə, ayrıca siyahı, "Geri al"; sayğaclar və prompt yalnız açıqları götürür. Yüklənən fayl bütün qəbul edilmişləri saxlayır. Əvvəl: Production / Dev süzgəcinin gizlətdikləri fayla düşmürdü | `internal/web/ui/app.js` (`riskBlock`, `mergeIssues`, `acceptedFile`), `internal/web/ui/style.css` | Eyni qayda hər yerdə |
| 2026-12-31 | Açar tapıntının bütün ifadəsini əhatə edir. Əvvəl: yalnız ilk sətri, ona görə `RUN`-ın davamında başqa skript, uzun yazılışlı volume-da başqa `source:` və ya Caddy-də başqa upstream qəbul edilmiş qalırdı | `internal/docker/statement.go`, `internal/webserver/statement.go`, `internal/scan/keys.go` (`statement`, `hash`) | Qəbul edilən yalnız istifadəçinin gördüyü olsun |
| 2026-12-31 | Node.js, nginx və Caddy-nin yeni zəifliyi qəbulu bitirir. Əvvəl: versiya eyni qaldıqca gizli qalırdı | `internal/report/report.go` (`Facts`), `internal/webserver/versions.go`, `internal/scan/keys.go` | Qəbuldan sonra tapılan zəiflik qəbul edilməyib |
| 2026-12-31 | MCP qəbulun haradan gəldiyini yazır (istifadəçi və ya fayl), siyahıdakı adlar «…» ilə yazılır. Əvvəl: fayldan gələn də "by the user" idi, servis adındakı sətir sonu yeni başlıq sala bilirdi | `internal/mcp/tools.go` (`acceptedBy`, `status`) | Agentə yalan mənbə və prompt injection |
| 2026-12-31 | `complete_task` qəbul edilmişi "ACCEPTED, not fixed" yazır, UI-da "qəbul edilib" nişanı var. Əvvəl: açıq olmayan hər şey "VERIFIED" idi | `internal/mcp/work.go` (`acceptedKeys`, `runComplete`), `internal/history/work.go`, `internal/web/ui/app.js` (`workPanel`) | `depgate-accept.json`-u özü yazan agent düzəltmədən təsdiq alırdı |
| 2026-12-31 | Paketin qəbulu bilinən zəifliklərin siyahısını (`vulns`) saxlayır, siyahıda olmayanı tapıntını açır. Siyahı yoxdursa, `at`-dan sonra dərc olunan açır (yeni sahə `advisories[].published`). Əvvəl: eyni versiyada yeni zəiflik müddət bitənə qədər gizli qalırdı | `internal/store/accept.go` (`covers`), `internal/store/acceptfile.go`, `internal/decide/vuln.go` | Qəbuldan sonra tapılan zəiflik qəbul edilməyib |
| 2026-12-31 | «Qəbul et» səhifənin göstərdiyi zəiflikləri göndərir (`seen`); son skanda başqası varsa heç nə qəbul edilmir. Əvvəl: pəncərə açıq ikən tapılan zəiflik də görünmədən qəbul olunurdu | `internal/store/accept.go` (`ErrNewVuln`), `internal/web/server.go`, `internal/web/ui/app.js` (`acceptBlock`) | Pəncərə açıq olanda səhifə yenilənmir |
| 2026-12-31 | Layihənin fayllarından gələn ad, qovluq və kod AI agentə yalnız adi ad, «…» və ya bağlanmayan kod kimi çatır. Əvvəl: servis adı, image teqi, `package.json` adı, asılılıq zənciri, fayl adı xam idi | `internal/report/report.go` (`Name`, `Path`, `Code`, `Image`), `internal/scan/scan.go` (`tidyNames`), `internal/mcp/*.go`, `internal/web/ui/app.js` (`asName`, `asPath`, `asCode`) | Prompt injection; `internal/mcp/foreign_test.go` bütün alətləri belə layihədə yoxlayır |
| 2026-12-31 | `get_history` paket adını, versiyanı və fayl yolunu yazılan yerdə işarələyir. Əvvəl: git commit-lərindəki lockfile-dan və köhnə skanlardan gələn ad xam idi | `internal/mcp/activity.go` (`writePkgs`, `spec`) | Tarixçənin iki mənbəyi var (skan və git), işarə ikisinin ortaq çıxışındadır |
| 2026-12-31 | Xəbərlərdəki əmrlərdə adlar shell üçün dırnaqlanır, düzgün olmayan ad və teqdən əmr yaranmır. Əvvəl: xam yazılırdı | `internal/news/news.go` (`shellArg`, `fixCmd`, `rebuildCmd`) | Kopyalanan əmr başqa əmr işlətməsin |

## Növbəti sessiya

- UI testi mətnləri və məntiqi yoxlayır, səhifənin düzülüşünü (mobil en, rənglər) yox: onlar brauzerdə əl ilə yoxlanıb.
