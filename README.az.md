<p align="center">
  <a href="./README.md">English</a> · <b>Azərbaycanca</b>
</p>

<img src="./assets/hero-az.svg" width="100%" alt="Shut Key — Node.js üçün lisenziya idarəetməsi" />

<h1 align="center">Tətbiqi təhvil ver, girişi özün idarə et.</h1>

<p align="center">
  Node.js tətbiqlərinə öz serverindən domen üzrə lisenziya ver.<br />
  Sınaq müddəti təyin et, tətbiqi yenidən yerləşdirmədən müştərinin girişini dayandır və ya bərpa et.
</p>

<p align="center">
  <a href="#quraşdırma"><b>Quraşdırma</b></a> &nbsp; · &nbsp;
  <a href="#express">Express SDK</a> &nbsp; · &nbsp;
  <a href="#api">API</a> &nbsp; · &nbsp;
  <a href="./SECURITY.md">Təhlükəsizlik</a> &nbsp; · &nbsp;
  <a href="./LICENSE">AGPL-3.0</a>
</p>

## Bütün müştərilər bir paneldə

Domenə görə müştərini tap, son yoxlama vaxtına və yaxın 14 gündə müddəti bitəcək lisenziyalara bax. Dəyişiklikləri əməliyyat jurnalından izlə.

[![Nümunə müştərilərlə idarəetmə paneli. Böyütmək üçün kliklə.](./assets/dashboard-az.png)](./assets/dashboard-az.png)

## Lisenziyanı dayandıranda nə baş verir?

Studio üçün sınaq müddəti bitir. Onun lisenziyasını dayandırırsan, digər iki müştəri isə işinə davam edir. SDK növbəti yoxlamada Studio üçün qorunan sorğuları bloklayır. Lisenziyanı yenidən aktivləşdirəndə ilk uğurlu yoxlama ilə giriş bərpa olunur.

![Studio API aktiv olduqda 200, dayandırıldıqda 503 qaytarır](./assets/flow-az.svg)

*Animasiya sürətləndirilib. SDK aktiv lisenziyanı 2 dəqiqədən bir, bloklanmış lisenziyanı 15 saniyədən bir yoxlayır.*

<details>
<summary><b>Kopyalanmış tətbiq, bağlantı itkisi və lisenziyanın ləğvi</b></summary>

- **Başqa domen** — SDK Ed25519 imzasını və tətbiqdə göstərilən domeni yoxlayır. Domenə icazə verilməyibsə, qorunan sorğulara HTTP 503 cavabı qaytarılır.
- **Hub ilə əlaqə kəsiləndə** — Yaddaşdakı imzalı icazə son uğurlu yoxlamadan etibarən adətən 6 saat qüvvədə qalır. Tətbiq yenidən başladıqda və ya Hub açıq şəkildə imtina etdikdə bu icazə silinir.
- **Ləğv** — `REVOKE` əməliyyatını geri qaytarmaq olmur. Girişi bərpa etmək üçün yeni açar lazımdır.

</details>

> **Qorumanın sərhədi** — Shut Key sorğulara girişi idarə edir. Node.js prosesi başlaya bilər. Mənbə kodunu dəyişə bilən şəxs yoxlamanı silə və ya domen ayarını dəyişə bilər. Vacib əməliyyatları öz serverində saxla və həmin serverə gələn sorğuların kimliyini yoxla. [Proksi nümunəsinə bax](./examples/client-shell/server.js).

## Quraşdırma

Aşağıdakı əmrlər üçün Node.js 22 istifadə et. Layihəni ilk dəfə quraşdıranda yerli ayar faylını yarat.

```bash
git clone https://github.com/sirincay/shutkey.git
cd shutkey
cp .env.example .env
```

`.env` faylında `HUB_ADMIN_PASSWORD` üçün güclü, unikal şifrə təyin et və Hub xidmətini başlat.

```bash
node --env-file=.env packages/hub/server.js
```

[Panelə daxil ol](http://127.0.0.1:4100) və açıq açarı kopyala. **Yeni açar** düyməsinə bas, müştərinin domenini daxil et və yaradılan lisenziyanı müştəri tətbiqinin server mühitində saxla.

**Docker Compose** — Docker üçün `.env` faylında `HOST=0.0.0.0` və `DATA_DIR=/data` yaz, sonra `docker compose up -d` əmrini icra et. Compose 4100 portunu bütün şəbəkə interfeyslərində açır. Girişi məhdudlaşdır və HTTPS istifadə et. `.env` və `data/` məxfi qalmalıdır. İmzalama açarının ehtiyat nüsxəsini saxla.

## Express

ES modullarından istifadə edən Express layihənə `packages/sdk` və `packages/core` qovluqlarını birlikdə köçür. Tətbiqin serverində bu dəyişənləri təyin et və yoxlamanı qorunan marşrutlardan əvvəl qoş.

| Dəyişən | Dəyər |
| --- | --- |
| `HUB_URL` | `https://licenses.example.com` |
| `HUB_PUBLIC_KEY_HEX` | Paneldən kopyalanan açıq açar |
| `LICENSE_KEY` | Müştəri üçün imzalanmış lisenziya |
| `CLIENT_DOMAIN` | `studio.example` |

```js
import express from "express";
import { createLicenseGuard } from "./packages/sdk/index.js";

const app = express();
const guard = createLicenseGuard({
  hubUrl: process.env.HUB_URL,
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX,
  licenseKey: process.env.LICENSE_KEY,
  host: process.env.CLIENT_DOMAIN,
});

await guard.checkNow();
guard.startHeartbeatLoop();
app.use(guard.expressMiddleware());
app.get("/", (req, res) => res.send("Studio"));
app.listen(3000);
```

**Yerli sınaq.** Hub eyni kompüterdə işləyirsə, tətbiqdə `HUB_URL=http://127.0.0.1:4100` təyin et. [Studio səhifəsini aç](http://127.0.0.1:3000), nümunə lisenziyanı dayandır və növbəti yoxlamadan sonra səhifəni yenilə. Lisenziyanı aktivləşdirib yenidən yoxla.

## API

| Sorğu | Təyinat |
| --- | --- |
| `GET /api/health` | Hub xidmətinin vəziyyəti |
| `GET /api/public-key` | Ed25519 açıq açarı |
| `POST /api/heartbeat` | Lisenziya və domen yoxlaması, imzalı icazə |
| `POST /api/alert` | Telegram və webhook bildirişləri |
| `POST /api/admin/login`, `POST /api/admin/logout` | İdarəçi sessiyasını açmaq və bağlamaq |
| `GET /api/admin/licenses`, `POST /api/admin/licenses` | Lisenziyaları göstərmək və yeni lisenziya yaratmaq |
| `PATCH /api/admin/licenses/:id`, `DELETE /api/admin/licenses/:id` | Lisenziyanı dəyişmək və ya silmək |

Müştərinin adını, icazəli domenləri və ya paketi dəyişdikdə, eləcə də müddəti uzatdıqda lisenziya yenidən imzalanır. Tətbiqdə `LICENSE_KEY` dəyərini yenilə.

## Əlavə imkanlar

- [CLI əmrləri](./README.md#cli-reference) ilə açar cütü yarat, lisenziya ver, imzanı internet bağlantısı olmadan yoxla və `pack` ilə layihəni SDK daxil olmaqla təhvilə hazırla (`.env`, `.git`, `node_modules` avtomatik ötürülür, `--minify` və `--strong` dəstəklənir).
- [Mühit dəyişənləri](./README.md#environment-variables) ilə Telegram bildirişlərini və sorğu limitlərini tənzimlə. Hər lisenziya üçün ayrıca webhook təyin edə bilərsən.
- [SDK](./packages/sdk/index.js) və [Hub](./packages/hub/server.js) kodunda yoxlamanın necə aparıldığına bax.

## Testlər

```bash
npm test
```

[AGPL-3.0 lisenziyası](./LICENSE) (istifadədə mənbə qeyd olunmalıdır: [github.com/sirincay/shutkey](https://github.com/sirincay/shutkey)) · [Təhlükəsizlik qaydaları](./SECURITY.md)
