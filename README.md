![NCANode](NCANode.png)

⭐ Приложение-сервер для работы с Электронно Цифровой Подписью (ЭЦП) РК

---

![License:MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)
![Downloads](https://img.shields.io/github/downloads/ncanode-kz/NCANode/total.svg)
![Docker Pulls](https://img.shields.io/docker/pulls/malikzh/ncanode)
[![Build CI and Test](https://github.com/ncanode-kz/NCANode/actions/workflows/build-ci.yml/badge.svg)](https://github.com/ncanode-kz/NCANode/actions/workflows/build-ci.yml)
![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/ncanode-kz/NCANode)
[![codecov](https://codecov.io/gh/ncanode-kz/NCANode/branch/master/graph/badge.svg?token=yk6ln3mlTB)](https://codecov.io/gh/ncanode-kz/NCANode)

---

## Возможности

- **Два варианта исполнения с единым REST API и конфигурацией `NCANODE_*`**:
  - **Нативный сервер на чистом Rust (`ncanode-rs`, директория [`rust/`](rust/))** — единый бинарник ~`7 МБ` без JVM и без проприетарных библиотек KalkanCrypt, старт ~`20 мс`, потребление памяти ~`11–34 МБ` RSS, ускорение `2.3x–4.4x` по RPS
  - **Классический сервер на Java 25 / Spring Boot (`NCANode.jar`)** — поверх официального провайдера KalkanCrypt JCA
- Кроссплатформенный сервер (Linux, macOS, Windows; `x86_64` и `arm64`)
- Работа с API посредством JSON (порт по умолчанию `14579`)
- Подпись и проверка XML данных с помощью `xmldsig` (`/xml/sign`, `/xml/verify`)
- Подпись и проверка WSSE (SOAP 1.1 / 1.2) для [SmartBridge](https://sb.egov.kz/) (`/wsse/sign`, `/wsse/verify`)
- Поддержка OCSP и потоковой zero-bloat индексации больших списков отзыва CRL
- Проверка валидности сертификатов X.509 и ключей PKCS#12 (включая цепочку доверия НУЦ РК, `/x509/*`, `/pkcs12/*`)
- Поддержка работы с CMS ([Cryptographic Message Syntax](https://en.wikipedia.org/wiki/Cryptographic_Message_Syntax)) и TSP-меток (RFC 3161)
- Поддержка множественных подписей для `xmldsig`, CMS и JWS, а также доподписания (`/cms/sign/add`, `/jws/sign/add`)
- Подпись и проверка PDF (`/pdf/sign`, `/pdf/verify`)
- Профили ETSI AdES для XML, CMS и PDF: **XAdES / CAdES / PAdES уровней B, T, LT, LTA** (эндпоинты `/xml/sign`, `/cms/sign`, `/pdf/sign` с параметром `xadesLevel` / `cadesLevel` / `padesLevel`)
- Достройка готовой подписи до уровня LT / LTA (`/cms/extend`, `/pdf/extend`)
- Проверка AdES-подписей: определение уровня, проверка метки времени, «доказанного времени подписи», вшитого отзыва (CRL/OCSP), грейдинг по ETSI EN 319 102-1
- Подпись и проверка произвольного JSON через JWS (`/jws/sign`, `/jws/sign/add`, `/jws/verify`) и JWT (`/jwt/encode`, `/jwt/decode`) для алгоритмов `GG2015`, `GG2004`, `ES256/384/512`, `RS256/384/512`
- Полная поддержка ключей и алгоритмов НУЦ РК: ГОСТ 2004, ГОСТ 2015 (256/512 бит), RSA и ECDSA
- Распределённая трассировка по OTLP (OpenTelemetry) и Docker

## Официальная группа в Telegram

В целях оперативного решения проблем / помощи создана официальная группа в Telegram:
http://t.me/ncanode

## Кому надо?

Если Вам необходимо реализовать подпись или проверку данных в формате XML, CMS, PDF, SOAP/WSSE или JWT/JWS на стороне сервера, Вы можете запустить NCANode и обращаться к нему по HTTP REST API.

## Кто использует?

Исходя из полученных писем от программистов, NCANode используется как в стартапах, так и в крупных финансовых и страховых компаниях.

## СМИ об NCANode

https://profit.kz/news/56732/Otkritij-kod-Beeline-Hacktoberfest-v-Kazahstane/

## Пример

Пример запроса на подпись XML (`POST /xml/sign`):

```json
{
  "xml": "<?xml version=\"1.0\" encoding=\"utf-8\"?><a><b>test</b></a>",
  "signers": [
    {
      "key": "MIIHTwIBAzCCBwkGCSqGS...",
      "password": "qwerty12"
    }
  ]
}
```

Пример ответа:

```json
{
  "status": 200,
  "message": "OK",
  "xml": "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"no\"?><a><b>test</b><ds:Signature x..."
}
```

## Документация

Документацию можно найти на http://ncanode.kz

Swagger: https://v3.ncanode.kz/swagger-ui/ (локально после запуска: `/v3/api-docs` и `/v3/api-docs.yaml`)

---

## Сборка и запуск

Вы можете использовать как нативную Rust-версию (`ncanode-rs`), так и классическую Java-версию (`NCANode.jar`). Оба сервера принимают одинаковые переменные окружения `NCANODE_*` и полностью совместимы по криптографии и форматам подписей.

### Вариант 1: Нативный сервер на Rust (`ncanode-rs` — рекомендуется)

Версия Rust: `stable` (edition 2024). Проприетарные библиотеки `kalkancrypt-*.jar` или C-библиотеки SDK **не требуются** — вся криптография НУЦ РК реализована на чистом Rust в [`rust/crates/`](rust/MAP.md).

```bash
# Сборка оптимизированного релизного бинарника -> rust/target/release/ncanode-rs (~7 МБ)
cargo build --release --manifest-path rust/Cargo.toml --bin ncanode-rs

# Запуск сервера (порт по умолчанию 14579)
./rust/target/release/ncanode-rs

# Прогон всех модульных, криптографических и сквозных тестов (XAdES/CAdES/PAdES B/T/LT/LTA)
cargo test --release --manifest-path rust/Cargo.toml --workspace

# Встроенный бенчмарк и проверка паритета API
cargo run --release --manifest-path rust/Cargo.toml --bin ncanode-bench
```

#### Архитектура Rust-крейтов (`rust/`)

| Крейт | Назначение |
| :--- | :--- |
| `ncanode-kalkan` | Чистая Rust-реализация ГОСТ 34.311-95, Стрибог-256/512, ГОСТ 28147-89, ЭЦП ГОСТ-2004/2015, RSA/ECDSA, PKCS#12 и X.509 |
| `ncanode-pki` | Потоковый индекс DER/PEM CRL, кэш УЦ/CRL, клиенты OCSP и TSP (RFC 3161), AdES-грейдинг ETSI EN 319 102-1 |
| `ncanode-cms` | CMS `SignedData` и профили CAdES B / T / LT / LTA (`/cms/*`) |
| `ncanode-xml` | C14N / Exclusive C14N, XMLDSig, XAdES B / T / LT / LTA (`/xml/*`) и SOAP WSSE (`/wsse/*`) |
| `ncanode-pdf` | Инкрементальная подпись PDF, `/DSS`, `/VRI`, `/DocTimeStamp` — PAdES B / T / LT / LTA (`/pdf/*`) |
| `ncanode-jose` | Подпись и проверка JWT (`/jwt/*`) и JWS (`/jws/*`) |
| `ncanode-types` | Модели запросов/ответов API, ошибки и конфигурация `NCANODE_*` |
| `app` (`ncanode-rs`) | HTTP-сервер на `axum`, планировщики кэша УЦ/CRL, `/actuator/health`, OpenAPI 3.1 |

#### Сравнение скорости и памяти (`Java 25` vs `Rust`)

Замер на локальном кэше НУЦ РК с CRL на 100 000 записей (`2.38 МБ` DER), ключом `GOST512` и 8 параллельными потоками:

| Метрика | Java 25 (`NCANode.jar`) | Rust (`ncanode-rs`) | Разница |
| :--- | ---: | ---: | ---: |
| Размер артефакта | `72.0 МБ` (+ JVM) | **`7.0 МБ`** | **`10.3x` меньше** |
| Холодный старт до `200 UP` | `2 349 мс` | **`19 мс`** | **`121x` быстрее** |
| Память RSS в простое (с CRL 100k) | `612.5 МБ` | **`11.1 МБ`** | **`55.1x` меньше RAM** |
| Память RSS под нагрузкой | `928.9 МБ` | **`33.5 МБ`** | **`27.8x` меньше RAM** |
| `POST /x509/info` (+ CRL 100k) | `457 RPS` (`17.1 мс` p50) | **`1 964 RPS`** (`3.8 мс` p50) | **`4.3x` быстрее** |
| `POST /cms/sign` (GOST-512 CAdES-B) | `559 RPS` (`13.9 мс` p50) | **`2 188 RPS`** (`3.3 мс` p50) | **`3.9x` быстрее** |
| `POST /cms/verify` (GOST-512 + CRL) | `253 RPS` (`30.6 мс` p50) | **`1 065 RPS`** (`7.2 мс` p50) | **`4.2x` быстрее** |
| `POST /xml/sign` (GOST-512 XAdES-B) | `500 RPS` (`15.3 мс` p50) | **`2 182 RPS`** (`3.5 мс` p50) | **`4.4x` быстрее** |
| `POST /pdf/sign` (GOST-512 PAdES-B) | `478 RPS` (`16.3 мс` p50) | **`1 914 RPS`** (`3.9 мс` p50) | **`4.0x` быстрее** |

---

### Вариант 2: Классический сервер на Java 25 / Spring Boot

> **Важно!** По требованию АО «НИТ» | НУЦ РК библиотеки `knca_provider_jce_kalkan-*.jar` и `kalkancrypt-xmldsig-*.jar` удалены из репозитория. Для сборки Java-версии необходимо поместить их из комплекта разработчика ([SDK НУЦ РК](https://pki.gov.kz/developers/)) в директорию `lib/`.

- Версия Gradle: `9.6`
- Версия Java: `25`

```bash
# Сборка JAR или WAR -> build/libs/NCANode.jar (NCANode.war)
./gradlew bootJar
./gradlew bootWar

# Запуск без предварительной сборки архива
./gradlew bootRun
```

### Запуск в Docker

Из готового образа:

```bash
docker volume create ncanode_cache
docker run -p 14579:14579 -v ncanode_cache:/app/cache -d malikzh/ncanode
```

Через Docker Compose (предварительно собрав `build/libs/NCANode.jar`):

```bash
docker compose build  # сборка образа
docker compose up -d  # запуск контейнера
docker compose ps     # проверка статуса контейнера
docker compose stop   # остановка контейнера
```

### После запуска

Проверить готовность сервера можно по адресу: http://localhost:14579/actuator/health

[Трассировка запросов](TRACING.md) — опционально.

---

## Contributors

<a href="https://github.com/ncanode-kz/NCANode/graphs/contributors">
  <img src="https://contributors-img.web.app/image?repo=ncanode-kz/NCANode" />
</a>

## Лицензия

Проект лицензирован под лицензией [MIT](LICENSE)

## Как отправить Pull Request

Если вы нашли и исправили ошибку, пожалуйста, отправьте Pull Request — я обязательно его рассмотрю.  
Если требуется срочное рассмотрение вашего PR, напишите в группу [Telegram](http://t.me/ncanode).

Сделано с ❤️
