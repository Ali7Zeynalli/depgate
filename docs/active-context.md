# Active context

## Son Sessiya

## 2026-12-31 — BUG FIX: "yoxlanmadı" ≠ "təmizdir", nginx siyahısı, prompt injection

- **Tapşırıq:** "yoxlanmadı" ilə "təmizdir" fərqləndirilsin (`--ci`, `check_package`, `complete_task`, tarixçə, UI); sonra Go versiyası yenilənsin; nginx siyahısı və AI prompt-larındakı işarəsiz kənar mətn düzəldilsin.
- **Branch:** `fix/unchecked-is-not-clean`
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

## Növbəti sessiya

- Yarımçıq skan sonuncu tam hesabatın üstünə yazılır, növbəti avtomatik skan isə adi intervalı gözləyir (standart 12 saat). Mənbə cavab verməyəndə tez təkrar cəhd faydalı olar.
- npm registry-də ayrı-ayrı versiya sorğusu 404-dən başqa xəta ilə bitəndə "npm bu versiyanı götürüb" yoxlaması həmin paket üçün səssiz ötürülür (`internal/decide/decide.go`, bölmə 2c). Registry tam susanda npm advisories də susur və paketlər "yoxlanmadı" olur; boşluq yalnız qismən nasazlıqdadır.
- Mobil enində (390px) yuxarıdakı mənbə xətası banner-i uzun URL-ə görə səhifəni üfüqi daşdırır (`.banner`, `internal/web/ui/style.css`). Panelin "Sistem" kartında da eynidir.
- nginx.org ciddilik yazmadığı üçün bütün nginx boşluqları `medium` görünür, ciddi olan da. OSV bəzi CVE-lərin ciddiliyini verir (2026-12-31: 5 CVE-dən 4-ü tapıldı, ən yenisi yox; 2-si yalnız CVSS v4, onu DepGate hesablamır).
- UI üçün avtomatik test yoxdur; bu sessiyada brauzerdə əl ilə yoxlanıb.
