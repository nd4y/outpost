# Первая локальная установка worker

[English](../en/worker-install.md) | [Описание кандидата](release-notes.md)

Используйте чистый изолированный стенд и тестовые учётные данные. Эта процедура устанавливает один worker и оставляет его остановленным. Для этой предварительной сборки поддержка в рабочем контуре не заявлена.

## Проверка кандидата и локальная сборка

Нужны Linux amd64 или arm64, Python 3.11+, GNU `sha256sum` и локальный Docker Engine с Unix-сокетом. На всех этапах используйте одни и те же ненулевые UID и GID. Среда должна обеспечивать изоляцию cgroup, лимиты в один CPU, 768 МиБ памяти без подкачки и 128 процессов, корневую файловую систему только для чтения и временную файловую систему на 64 МиБ.

Начните в корне **проверенной распаковки**. Сверьте репозиторий, идентификатор запуска и номер попытки в `candidate.json` с независимо выбранной сборкой. Задайте `CANDIDATE_SHA256` по отдельно сохранённой сумме SHA-256 этого файла, `REVISION` по полному хешу выбранного коммита, а `ARCH` по архитектуре хоста (`amd64` или `arm64`). При любом расхождении остановитесь. Сохраните выведенный идентификатор локального образа (`sha256:...`) для обоих этапов.

```sh
set -eu
printf '%s  candidate.json\n' "$CANDIDATE_SHA256" | sha256sum --strict --check -
sha256sum --strict --check SHA256SUMS
python3 -I - "$REVISION" "$ARCH" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(".")
c = json.loads((root / "candidate.json").read_bytes())
d = json.loads((root / "distribution/manifest.json").read_bytes())
if not (c["commit"] == d["revision"] == sys.argv[1]
        and "install/bootstrap-worker.py" in c["files"]
        and c["nativeArchitecture"] == sys.argv[2] in d["architectures"]):
    sys.exit(1)
for name, record in c["files"].items():
    with (root / name).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            sys.exit(1)
PY
image=$(docker build --quiet --network=none --pull=false --platform "linux/$ARCH" \
  --build-arg "TARGETARCH=$ARCH" --build-arg "REVISION=$REVISION" distribution)
OUTPOST_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
printf '%s\n' "$OUTPOST_IMAGE"
```

## Подготовка данных владельца

До создания каталогов убедитесь, что выбранный диск разблокирован и смонтирован. Вне распаковки подготовьте два новых каталога с абсолютными путями, правами `0700` и владельцем-оператором. Исключите ссылки и вложение одного каталога в другой. Укажите в `OUTPOST_DATA` пустой корень данных на этом диске, в `OUTPOST_PRIVATE` - закрытый каталог.

В закрытом каталоге нужны ровно пять непустых обычных файлов без ссылок с правами `0600`. Их предоставляет владелец стенда. Файлы должны принадлежать оператору.

- В `ca.crt`, `node.crt` и `node.key` поместите доверенный сертификат УЦ, действующую цепочку клиентского сертификата Ed25519 и соответствующий закрытый ключ в PEM. Независимо сверьте `NODE_ID` с владельцем. Это SHA-256 от DER-представления SubjectPublicKeyInfo конечного сертификата в виде строчных шестнадцатеричных цифр.
- В `policy.json` нужна действующая конфигурация этого узла с подписью владельца. Закрытые ключи полномочных сторон и материалы восстановления храните отдельно.
- Для `bootstrap-template.json` подставьте в шаблон идентификатор узла и 32-байтовый открытый ключ владельца в base64. Оставьте привязку тома и данные доступа к внешним хранилищам пустыми.

```json
{
  "format": "outpost-bootstrap-2",
  "volume": {},
  "directory": "/var/lib/outpost/worker",
  "node": "NODE_ID",
  "ownerPublicKey": "OWNER_PUBLIC_KEY_BASE64",
  "certificateFile": "/run/outpost/node.crt",
  "privateKeyFile": "/run/outpost/node.key",
  "caFile": "/run/outpost/ca.crt",
  "credentialFiles": {}
}
```

## Предварительная проверка и подтверждение

Установщик проверяет изоляцию до подключения закрытых файлов. Одноразовые контейнеры выполняются с отключённой сетью.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA"
```

В ответе должны быть `outpost-worker-install-1`, `initialized=false` и `started=false`. Сверьте образ, версию, архитектуру, UID/GID, узел, ревизию конфигурации и идентификаторы обоих каталогов с выбранными путями и точками монтирования. Только после одобрения присвойте `REVIEWED_PLAN_SHA256` значение `planSHA256` **из этого ответа**. Продолжайте в той же оболочке с теми же входными данными.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" \
  --approve "$REVIEWED_PLAN_SHA256"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -d "$OUTPOST_DATA/worker"
test -s "$OUTPOST_PRIVATE/worker.json"
```

Проверьте совпадение плана и идентификаторов, а также `initialized=true` и `started=false`. У worker появилась привязка тома с эпохой 1, политика сохранена локально. При отдельном разрешённом запуске подключите закрытый каталог только для чтения и подтвердите `ACTIVE` для нужного узла и ревизии конфигурации. Регистрация узла в центре в эту процедуру не входит.

## Сбой и откат

При ошибке сохраните оба каталога и одобренный план для разбора. Не удаляйте маркер и не повторяйте инициализацию поверх существующего состояния. Перед изменением формата сохраните прежний образ, профили и отдельную пригодную для восстановления копию. Для отката используйте в изоляции совместимую версию читателя и копию до обновления. Перед возобновлением работы проверьте восстановленные байты и атрибуты. Для обращения за поддержкой сохраните сумму кандидата, версию, идентификатор образа и обезличенный результат. Не прикладывайте закрытые файлы.
